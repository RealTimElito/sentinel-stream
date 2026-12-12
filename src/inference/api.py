"""FastAPI inference service."""

from __future__ import annotations

import asyncio
import copy
import logging
import os
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Literal, Optional

import torch
import uvicorn
import yaml
from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    WebSocket,
    WebSocketDisconnect,
    WebSocketException,
)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette import status

from ..ml.explainability import TGNExplainer
from ..ml.graph_construction import (
    NetworkGraphBuilder,
    aggregate_flows_by_time_window,
)
from ..ml.tgn_model import TemporalGraphNetwork
from ..utils.feature_engineering import extract_flow_features
from ..export.routes import router as siem_router
from .analyst import router as analyst_router
from .auth import Principal, principal_from_websocket, require, scoring_socket_allowed
from ..pipeline.worker import checkpoint_rejected, run_production_profile_worker
from .checkpoint import SCORER_MODEL_CONFIG, load_into
from .readiness import FEATURE_VERSION, decide

if TYPE_CHECKING:
    from ..ingestion.redis_buffer import RedisBuffer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

inference_service: Optional["InferenceService"] = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global inference_service
    try:
        inference_service = InferenceService()
        start_worker = inference_service.redis_buffer is not None
        if os.environ.get("SENTINEL_PROFILE") == "production":
            start_worker = True
        if start_worker:
            asyncio.create_task(inference_service.process_redis_stream())
        logger.info("Inference service started")
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to start inference service: %s", exc)
    yield
    inference_service = None


app = FastAPI(
    title="Sentinel-Stream Inference API",
    version="0.1.0",
    description="Real-time TGN anomaly scoring for network flows",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyst_router)
app.include_router(siem_router)


class FlowData(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 6
    timestamp: float
    packet_size: int = Field(default=64, ge=0)
    tcp_flags: Optional[int] = None


class PredictionResponse(BaseModel):
    anomaly_score: float
    is_anomaly: bool
    explanation: Optional[Dict[str, Any]] = None
    topology: Optional[Dict[str, Any]] = None


@dataclass
class _ReadinessSnapshot:
    state_dict: Dict[str, torch.Tensor]
    manifest: Optional[Dict[str, Any]]
    production_ready: bool
    demo_compatible: bool
    model_trained: bool
    readiness_reason: str


class InferenceService:
    """Inference service for real-time predictions."""

    def __init__(
        self,
        config_path: str = "configs/inference_config.yaml",
        *,
        feature_version: Optional[str] = None,
        allow_test_approval: bool = False,
    ):
        with open(config_path, "r", encoding="utf-8") as handle:
            self.config = yaml.safe_load(handle)

        self.device = torch.device(self.config["model"].get("device", "cpu"))
        self.model_trained = False
        self.production_ready = False
        self.demo_compatible = False
        self.manifest: Optional[Dict[str, Any]] = None
        self.readiness_reason = "checkpoint_missing"
        self._allow_test_approval = allow_test_approval is True
        selected = FEATURE_VERSION if feature_version is None else feature_version
        self._expected_feature_version = (
            selected if isinstance(selected, str) and selected.strip() else None
        )
        self._rollback_snapshot: Optional[_ReadinessSnapshot] = None
        self.threshold = float(self.config["model"]["threshold"])
        self.model = self._load_model()
        self.model.eval()
        self.graph_builder = NetworkGraphBuilder(
            time_window=self.config.get("data", {}).get("time_window", 60.0)
        )
        self.redis_buffer: Optional[RedisBuffer] = None
        self._init_redis()

    def _init_redis(self) -> None:
        redis_config = self.config.get("redis", {})
        if not redis_config.get("enabled", True):
            logger.info("Redis stream consumer disabled by config")
            return
        try:
            # Deferred: a missing Redis client must not prevent this module from importing.
            from ..ingestion.redis_buffer import RedisBuffer

            self.redis_buffer = RedisBuffer(
                host=os.getenv("REDIS_HOST", redis_config.get("host", "localhost")),
                port=int(os.getenv("REDIS_PORT", redis_config.get("port", 6379))),
                stream_name=redis_config.get("stream_name", "network_flows"),
            )
        except Exception as exc:  # noqa: BLE001 - startup should stay up without Redis
            logger.warning("Redis unavailable (%s); stream consumer disabled", exc)
            self.redis_buffer = None

    def _load_model(self) -> TemporalGraphNetwork:
        model_path = os.getenv(
            "MODEL_PATH", self.config["model"].get("path", "./models/tgn_model.pt")
        )
        model = TemporalGraphNetwork(
            node_dim=_scorer_int("node_dim"),
            edge_dim=_scorer_int("edge_dim"),
            time_dim=_scorer_int("time_dim"),
            memory_dim=_scorer_int("memory_dim"),
            message_dim=_scorer_int("message_dim"),
            num_layers=_scorer_int("num_layers"),
            num_heads=_scorer_int("num_heads"),
            dropout=_scorer_dropout(),
        )
        self.model = model.to(self.device)
        self._apply_checkpoint(model_path)
        return self.model

    def _apply_checkpoint(self, path: str) -> None:
        loaded = load_into(self.model, path)
        ready, reason = decide(
            loaded,
            expected_feature_version=self._expected_feature_version,
            allow_test_approval=self._allow_test_approval,
        )
        self.manifest = loaded.manifest
        self.demo_compatible = loaded.weights_loaded
        self.model_trained = loaded.weights_loaded
        self.production_ready = ready
        self.readiness_reason = reason
        if loaded.status == "missing":
            logger.warning(
                "Model file not found at %s; using randomly initialized weights. "
                "Run: python scripts/create_demo_model.py",
                path,
            )
        elif self.production_ready:
            logger.info("Production checkpoint loaded from %s", path)
        else:
            logger.warning("Checkpoint at %s is not production ready (%s)", path, reason)

    def activate(self, checkpoint_path: str) -> bool:
        """Replace the loaded checkpoint and return the new production_ready value."""
        self._rollback_snapshot = self._capture_snapshot()
        self._apply_checkpoint(checkpoint_path)
        self.model.eval()
        return self.production_ready

    def rollback(self) -> bool:
        """Restore the checkpoint captured by the previous activate call."""
        snapshot = self._rollback_snapshot
        if snapshot is None:
            raise RuntimeError("no readiness snapshot to restore")
        self._rollback_snapshot = None
        self.model.load_state_dict(snapshot.state_dict)
        self.model.eval()
        self.manifest = snapshot.manifest
        self.production_ready = snapshot.production_ready
        self.demo_compatible = snapshot.demo_compatible
        self.model_trained = snapshot.model_trained
        self.readiness_reason = snapshot.readiness_reason
        return self.production_ready

    def _capture_snapshot(self) -> _ReadinessSnapshot:
        return _ReadinessSnapshot(
            state_dict={
                key: value.detach().clone() for key, value in self.model.state_dict().items()
            },
            manifest=copy.deepcopy(self.manifest),
            production_ready=self.production_ready,
            demo_compatible=self.demo_compatible,
            model_trained=self.model_trained,
            readiness_reason=self.readiness_reason,
        )

    def _decision_threshold(self) -> float:
        if self.production_ready and isinstance(self.manifest, dict):
            thresholds = self.manifest.get("thresholds")
            if isinstance(thresholds, dict) and "decision_threshold" in thresholds:
                value = thresholds["decision_threshold"]
                if not isinstance(value, bool) and isinstance(value, (int, float)):
                    return float(value)
        return float(self.threshold)

    def _flows_to_dicts(self, flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        normalized = []
        for flow in flows:
            item = dict(flow)
            if "size" not in item:
                item["size"] = item.get("packet_size", 0)
            if "packet_size" not in item:
                item["packet_size"] = item.get("size", 0)
            normalized.append(item)
        return normalized

    def _build_topology(
        self, flows: List[Dict[str, Any]], is_anomaly: bool, score: float
    ) -> Dict[str, Any]:
        nodes = {}
        links = []
        for flow in flows:
            src = str(flow["src_ip"])
            dst = str(flow["dst_ip"])
            nodes[src] = {
                "id": src,
                "label": src,
                "group": 0,
                "anomaly": bool(is_anomaly),
            }
            nodes[dst] = {
                "id": dst,
                "label": dst,
                "group": 1,
                "anomaly": bool(is_anomaly),
            }
            links.append(
                {
                    "source": src,
                    "target": dst,
                    "value": max(score, 0.05),
                    "anomaly": bool(is_anomaly),
                }
            )
        return {"nodes": list(nodes.values()), "links": links}

    def predict(self, flows: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not flows:
            return {
                "anomaly_score": 0.0,
                "is_anomaly": False,
                "explanation": None,
                "topology": {"nodes": [], "links": []},
            }

        flows = self._flows_to_dicts(flows)
        aggregated_flows = aggregate_flows_by_time_window(flows)
        for flow in aggregated_flows:
            flow["features"] = extract_flow_features(flow.get("packets", []))

        graph = self.graph_builder.build_temporal_graph(aggregated_flows).to(self.device)
        with torch.no_grad():
            predictions, _ = self.model(graph)
            avg_score = float(torch.sigmoid(predictions.mean()).item())

        is_anomaly = avg_score > self._decision_threshold()
        result: Dict[str, Any] = {
            "anomaly_score": avg_score,
            "is_anomaly": is_anomaly,
            "explanation": None,
            "topology": self._build_topology(aggregated_flows, is_anomaly, avg_score),
        }

        if self.config.get("explainability", {}).get("enable_shap", False):
            try:
                explainer = TGNExplainer(self.model, device=str(self.device))
                explanation = explainer.explain_graph(graph.cpu())
                result["explanation"] = {
                    "top_nodes": explanation["node_importance"].tolist(),
                    "top_edges": explanation["edge_importance"].tolist(),
                }
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to generate explanation: %s", exc)

        return result

    async def process_redis_stream(self) -> None:
        if os.environ.get("SENTINEL_PROFILE") == "production":
            await run_production_profile_worker(self)
            return
        if self.redis_buffer is None:
            return

        consumer_group = self.config["redis"]["consumer_group"]
        consumer_name = "inference_worker_1"
        batch_size = self.config["redis"]["batch_size"]
        block_time = self.config["redis"]["block_time"]
        flows_buffer: List[Dict[str, Any]] = []

        while True:
            try:
                messages = self.redis_buffer.read_messages(
                    consumer_group=consumer_group,
                    consumer_name=consumer_name,
                    count=batch_size,
                    block=block_time,
                )
                for msg in messages:
                    fields = msg["fields"]
                    flows_buffer.append(
                        {
                            "src_ip": fields["src_ip"],
                            "dst_ip": fields["dst_ip"],
                            "src_port": int(fields["src_port"]),
                            "dst_port": int(fields["dst_port"]),
                            "protocol": int(fields["protocol"]),
                            "timestamp": float(fields["timestamp"]),
                            "size": int(fields["packet_size"]),
                            "packet_size": int(fields["packet_size"]),
                        }
                    )
                    if len(flows_buffer) >= batch_size:
                        result = self.predict(flows_buffer)
                        logger.info(
                            "Processed %s flows, anomaly=%s score=%.4f",
                            len(flows_buffer),
                            result["is_anomaly"],
                            result["anomaly_score"],
                        )
                        flows_buffer = []
                    self.redis_buffer.acknowledge(consumer_group, msg["id"])
                await asyncio.sleep(0.1)
            except Exception as exc:  # noqa: BLE001
                logger.error("Error processing Redis stream: %s", exc)
                await asyncio.sleep(1)


_ScorerIntKey = Literal[
    "node_dim",
    "edge_dim",
    "time_dim",
    "memory_dim",
    "message_dim",
    "num_layers",
    "num_heads",
]


def _scorer_int(name: _ScorerIntKey) -> int:
    """Return one beta-scorer dimension. The shipped values are unchanged."""
    value = SCORER_MODEL_CONFIG[name]
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise TypeError(f"SCORER_MODEL_CONFIG[{name}] must be an int")


def _scorer_dropout() -> float:
    """Return the beta-scorer dropout. The shipped value is unchanged."""
    value = SCORER_MODEL_CONFIG["dropout"]
    if isinstance(value, float):
        return value
    raise TypeError("SCORER_MODEL_CONFIG[dropout] must be a float")


def _production_scoring_refusal(service: InferenceService) -> str | None:
    """Return why production must not score, or None when this profile may.

    The fixture profile returns None so a demo checkpoint can still be scored.
    Production refuses every ``checkpoint_rejected`` reason: missing, corrupt,
    incompatible, demo-only, untrusted, and a mismatched digest. Demo-only is
    refused even when ``production_ready`` was left set. This does not change
    ``production_ready``.
    """
    if os.environ.get("SENTINEL_PROFILE") != "production":
        return None
    return checkpoint_rejected(service)


def _refuse_production_demo_checkpoint(service: InferenceService) -> None:
    """Raise before predict when the production profile rejects the checkpoint."""
    reason = _production_scoring_refusal(service)
    if reason is None:
        return
    raise HTTPException(
        status_code=503,
        detail={
            "error": "production_scoring_declined",
            "production_ready": False,
            "reason": reason,
        },
    )


def _production_declined(service: InferenceService) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "error": "production_scoring_declined",
            "production_ready": False,
            "reason": service.readiness_reason,
        },
    )


@app.get("/")
async def root() -> Dict[str, str]:
    return {"message": "Sentinel-Stream Inference API", "status": "running"}


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "healthy" if inference_service is not None else "degraded",
        "model_loaded": inference_service is not None,
        "model_trained": bool(inference_service.model_trained if inference_service else False),
        "redis_connected": bool(
            inference_service.redis_buffer is not None if inference_service else False
        ),
        "production_ready": bool(
            inference_service.production_ready if inference_service else False
        ),
    }


@app.post("/predict", response_model=PredictionResponse)
async def predict(
    flows: List[FlowData],
    _: Principal = Depends(require("act")),
) -> PredictionResponse:
    if inference_service is None:
        raise HTTPException(status_code=503, detail="Inference service not initialized")
    _refuse_production_demo_checkpoint(inference_service)
    if not inference_service.production_ready:
        raise _production_declined(inference_service)
    flows_dict = [flow.model_dump() for flow in flows]
    try:
        result = inference_service.predict(flows_dict)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Prediction failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return PredictionResponse(**result)


@app.post("/demo/predict")
async def demo_predict() -> PredictionResponse:
    """Score a small synthetic flow batch (useful for dashboard smoke tests)."""
    if inference_service is None:
        raise HTTPException(status_code=503, detail="Inference service not initialized")
    _refuse_production_demo_checkpoint(inference_service)
    if not inference_service.demo_compatible:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "demo_scoring_unavailable",
                "production_ready": False,
                "reason": inference_service.readiness_reason,
            },
        )

    now = time.time()
    flows = [
        {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 44321,
            "dst_port": 80,
            "protocol": 6,
            "timestamp": now,
            "packet_size": 120,
        },
        {
            "src_ip": "10.0.0.2",
            "dst_ip": "10.0.0.3",
            "src_port": 80,
            "dst_port": 443,
            "protocol": 6,
            "timestamp": now + 0.2,
            "packet_size": 900,
        },
        {
            "src_ip": "10.0.0.8",
            "dst_ip": "10.0.0.1",
            "src_port": 22,
            "dst_port": 51515,
            "protocol": 6,
            "timestamp": now + 0.4,
            "packet_size": 64,
        },
    ]
    return PredictionResponse(**inference_service.predict(flows))


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    principal = principal_from_websocket(websocket)
    if not scoring_socket_allowed(principal):
        raise WebSocketException(code=status.WS_1008_POLICY_VIOLATION, reason="unauthorized")
    await websocket.accept()
    try:
        while True:
            data = await websocket.receive_json()
            if inference_service is None:
                await websocket.send_json({"error": "Inference service not initialized"})
                continue
            if "flows" not in data:
                await websocket.send_json({"error": "Invalid request format"})
                continue
            refusal = _production_scoring_refusal(inference_service)
            if refusal is not None:
                await websocket.send_json(
                    {
                        "error": "production_scoring_declined",
                        "production_ready": False,
                        "reason": refusal,
                    }
                )
                continue
            if not inference_service.production_ready:
                await websocket.send_json(
                    {
                        "error": "production_scoring_declined",
                        "production_ready": False,
                        "reason": inference_service.readiness_reason,
                    }
                )
                continue
            result = inference_service.predict(data["flows"])
            await websocket.send_json(result)
    except WebSocketDisconnect:
        logger.info("WebSocket disconnected")
    except Exception as exc:  # noqa: BLE001
        logger.error("WebSocket error: %s", exc)
        await websocket.close()


if __name__ == "__main__":
    with open("configs/inference_config.yaml", "r", encoding="utf-8") as handle:
        config = yaml.safe_load(handle)
    server_config = config["server"]
    uvicorn.run(
        app,
        host=server_config["host"],
        port=server_config["port"],
        log_level=server_config["log_level"],
    )
