import { useState } from 'react';
import FixtureNotice from './FixtureNotice';

export default function FeedbackScreen({ view }) {
  const [openId, setOpenId] = useState('');
  const open = view.feedback.find((item) => item.feedback_id === openId);

  return (
    <section className="bg-slate-800 rounded-lg border border-slate-700 p-4">
      <h2 className="text-xl font-semibold mb-2">Feedback</h2>
      <FixtureNotice scaleId={view.severity_scale_id} />
      <ul aria-label="Feedback" className="space-y-2">
        {view.feedback.map((item) => (
          <li key={item.feedback_id} className="bg-slate-900 rounded p-3 border border-slate-700">
            <div>{item.feedback_id}</div>
            <div className="text-sm text-slate-400">Alert {item.alert_id}</div>
            <button
              type="button"
              className="mt-2 text-sm text-sentinel-blue"
              onClick={() => setOpenId(item.feedback_id)}
            >
              Review {item.feedback_id}
            </button>
          </li>
        ))}
      </ul>
      {open && (
        <p className="mt-4 text-sm text-slate-200" aria-label="Feedback note">
          Action {open.action}. Note {open.note.value}.
        </p>
      )}
    </section>
  );
}
