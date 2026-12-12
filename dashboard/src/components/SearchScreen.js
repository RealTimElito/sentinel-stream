import { useState } from 'react';
import FixtureNotice from './FixtureNotice';
import { searchFixture } from '../analyst/searchFixture';

export default function SearchScreen({ view }) {
  const [query, setQuery] = useState('');
  const results = searchFixture(view, query);

  return (
    <section className="bg-slate-800 rounded-lg border border-slate-700 p-4">
      <h2 className="text-xl font-semibold mb-2">Search</h2>
      <FixtureNotice scaleId={view.severity_scale_id} />
      <label htmlFor="fixture-search" className="block text-sm text-slate-300 mb-2">
        Search fixture records
      </label>
      <input
        id="fixture-search"
        className="w-full bg-slate-900 border border-slate-600 rounded px-3 py-2 text-slate-100"
        value={query}
        onChange={(event) => setQuery(event.target.value)}
        placeholder="alert, incident, sensor, or feedback id"
      />
      {query.trim() === '' ? (
        <p className="mt-4 text-slate-400">Type a sensor, alert, incident, or feedback id.</p>
      ) : (
        <ul aria-label="Search results" className="mt-4 space-y-2">
          {results.length === 0 ? (
            <li className="text-slate-400">No fixture records match.</li>
          ) : (
            results.map((item) => (
              <li key={`${item.kind}-${item.id}`} className="bg-slate-900 rounded p-3 border border-slate-700">
                {item.label}
              </li>
            ))
          )}
        </ul>
      )}
    </section>
  );
}
