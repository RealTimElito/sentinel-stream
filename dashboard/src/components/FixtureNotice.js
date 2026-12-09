export default function FixtureNotice({ scaleId }) {
  return (
    <p className="text-sm text-slate-400 mb-4">
      Synthetic fixture {scaleId}. Severity labels are not a release scale.
    </p>
  );
}
