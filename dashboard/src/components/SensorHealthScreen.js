import FixtureNotice from './FixtureNotice';

export default function SensorHealthScreen({ view }) {
  return (
    <section className="bg-slate-800 rounded-lg border border-slate-700 p-4">
      <h2 className="text-xl font-semibold mb-2">Sensor health</h2>
      <FixtureNotice scaleId={view.severity_scale_id} />
      <ul aria-label="Sensor health" className="space-y-2">
        {view.sensors.map((sensor) => (
          <li key={sensor.sensor_id} className="bg-slate-900 rounded p-3 border border-slate-700">
            <div className="font-medium">{sensor.sensor_id}</div>
            <div className="text-sm text-slate-300">Status {sensor.status}</div>
            <div className="text-sm text-slate-400">Last seen {sensor.last_seen}</div>
            <div className="text-sm text-slate-400">{sensor.note}</div>
          </li>
        ))}
      </ul>
    </section>
  );
}
