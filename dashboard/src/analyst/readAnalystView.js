import analystView from '../fixtures/analystView.json';

export function readAnalystView() {
  if (analystView.input_class !== 'synthetic_fixture') {
    throw new Error('dashboard fixture input_class must be synthetic_fixture');
  }
  if (analystView.severity_scale_status !== 'not_a_release_scale') {
    throw new Error('dashboard severity scale must stay unmarked as a release scale');
  }
  return analystView;
}
