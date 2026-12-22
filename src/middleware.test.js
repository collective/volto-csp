import { setCspHeader } from './middleware';

jest.mock('./helpers/ContentSecurityPolicy', () => ({
  ContentSecurityPolicy: () => "default-src 'self';",
}));

const REPORT_URL = 'https://example.org/reports';

const headersFor = (env) => {
  const headers = {};
  const saved = { ...process.env };
  Object.assign(process.env, env);
  setCspHeader(
    {},
    {
      locals: { cspNonce: 'abc' },
      setHeader: (name, value) => {
        headers[name] = value;
      },
    },
    { dispatch: () => {} },
  );
  process.env = saved;
  return headers;
};

describe('setCspHeader', () => {
  it('sends a Report-To header browsers can parse', () => {
    const headers = headersFor({ RAZZLE_CSP_REPORT: REPORT_URL });
    expect(JSON.parse(headers['Report-To'])).toEqual({
      group: 'csp-endpoint',
      max_age: 10886400,
      include_subdomains: true,
      endpoints: [{ url: REPORT_URL }],
    });
    expect(headers['Reporting-Endpoints']).toBe(
      `csp-endpoint="${REPORT_URL}"`,
    );
  });

  it('points NEL at the Report-To group', () => {
    const headers = headersFor({
      RAZZLE_CSP_REPORT: REPORT_URL,
      RAZZLE_CSP_NEL_FAILURE: '0.1',
    });
    expect(JSON.parse(headers['NEL']).report_to).toBe(
      JSON.parse(headers['Report-To']).group,
    );
  });
});
