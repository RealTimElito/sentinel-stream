import { useState } from 'react';
import FixtureNotice from './FixtureNotice';

function byObserved(field) {
  return (left, right) => Number(left[field]) - Number(right[field]);
}

export default function TimelineScreen({ view }) {
  const [selectedAlert, setSelectedAlert] = useState('');
  const [selectedIncident, setSelectedIncident] = useState('');
  const alerts = [...view.alerts].sort(byObserved('first_observed'));
  const incidents = [...view.incidents].sort(byObserved('opened_at'));
  const openAlert = alerts.find((alert) => alert.alert_id === selectedAlert);
  const openIncident = incidents.find((incident) => incident.incident_id === selectedIncident);

  return (
    <section className="bg-slate-800 rounded-lg border border-slate-700 p-4 space-y-6">
      <div>
        <h2 className="text-xl font-semibold mb-2">Alert timeline</h2>
        <FixtureNotice scaleId={view.severity_scale_id} />
        <ol aria-label="Alert timeline" className="space-y-2">
          {alerts.map((alert) => (
            <li key={alert.alert_id} className="bg-slate-900 rounded p-3 border border-slate-700">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>{alert.alert_id}</span>
                <span className="text-sm text-slate-400">{alert.first_observed}</span>
              </div>
              <button
                type="button"
                className="mt-2 text-sm text-sentinel-blue"
                onClick={() => setSelectedAlert(alert.alert_id)}
              >
                Inspect {alert.alert_id}
              </button>
            </li>
          ))}
        </ol>
        {openAlert && (
          <p className="mt-3 text-sm text-slate-200" aria-label="Selected alert">
            {openAlert.alert_id} status {openAlert.status}. Severity {openAlert.severity}.
            From {openAlert.source} to {openAlert.destination}. {openAlert.summary}
          </p>
        )}
      </div>
      <div>
        <h2 className="text-xl font-semibold mb-2">Incident timeline</h2>
        <ol aria-label="Incident timeline" className="space-y-2">
          {incidents.map((incident) => (
            <li key={incident.incident_id} className="bg-slate-900 rounded p-3 border border-slate-700">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>{incident.title}</span>
                <span className="text-sm text-slate-400">{incident.opened_at}</span>
              </div>
              <button
                type="button"
                className="mt-2 text-sm text-sentinel-blue"
                onClick={() => setSelectedIncident(incident.incident_id)}
              >
                Inspect {incident.incident_id}
              </button>
            </li>
          ))}
        </ol>
        {openIncident && (
          <p className="mt-3 text-sm text-slate-200" aria-label="Selected incident">
            {openIncident.incident_id} status {openIncident.status}. Alerts {openIncident.alert_ids.join(', ')}.
          </p>
        )}
      </div>
    </section>
  );
}
