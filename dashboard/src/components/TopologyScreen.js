import FixtureNotice from './FixtureNotice';
import NetworkTopology from './NetworkTopology';

export default function TopologyScreen({ view }) {
  const { nodes, links } = view.topology;

  return (
    <section className="bg-slate-800 rounded-lg border border-slate-700 p-4">
      <h2 className="text-xl font-semibold mb-2">Topology</h2>
      <FixtureNotice scaleId={view.severity_scale_id} />
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-300 mb-2">Nodes</h3>
          <ul aria-label="Topology nodes" className="space-y-1 text-sm">
            {nodes.map((node) => (
              <li key={node.id}>{node.label}</li>
            ))}
          </ul>
        </div>
        <div className="lg:col-span-2">
          <h3 className="text-sm font-semibold text-slate-300 mb-2">Links</h3>
          <ul aria-label="Topology links" className="space-y-1 text-sm">
            {links.map((link) => (
              <li key={`${link.source}-${link.target}`}>
                {link.source} to {link.target}
              </li>
            ))}
          </ul>
        </div>
      </div>
      <NetworkTopology data={view.topology} />
    </section>
  );
}
