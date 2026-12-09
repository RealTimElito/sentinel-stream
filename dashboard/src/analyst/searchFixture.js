function row(kind, id, record) {
  return {
    kind,
    id,
    label: `${kind}: ${id}`,
    text: JSON.stringify(record).toLowerCase()
  };
}

export function searchFixture(view, query) {
  const needle = query.trim().toLowerCase();
  if (!needle) {
    return [];
  }
  const rows = [
    ...view.alerts.map((alert) => row('alert', alert.alert_id, alert)),
    ...view.incidents.map((incident) => row('incident', incident.incident_id, incident)),
    ...view.sensors.map((sensor) => row('sensor', sensor.sensor_id, sensor)),
    ...view.feedback.map((feedback) => row('feedback', feedback.feedback_id, feedback))
  ];
  return rows.filter((item) => item.text.includes(needle) || item.label.toLowerCase().includes(needle));
}
