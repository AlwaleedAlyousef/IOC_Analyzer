"""Evaluate specific laboratory expectations; this is not a detection benchmark."""
import json
from pathlib import Path
import sys

def verify(report):
    matched={source:[] for source in ('dns','proxy')}
    for item in report['timeline']:
        matched[item['source']].append(report['evidence'][item['source']]['events'][item['event_index']])
    dns=matched['dns']; proxy=matched['proxy']
    checks={
        'no_rejected_rows':report['summary']['rejected_rows']==0,
        'three_expected_dns_names':{e['query_key'] for e in dns}=={'portal.lab.test','blocked.lab.test','quiet.lab.test'},
        'three_matching_proxy_events':len(proxy)==3,
        'successful_exact_url':any(e['target']=='http://portal.lab.test:8080/Login?Token=AbC' and e['http_status']==200 for e in proxy),
        'proxy_denial':any(e['host_key']=='blocked.lab.test' and e['observation']=='proxy_denied' for e in proxy),
        'origin_403_not_proxy_denial':any(e['target']=='http://portal.lab.test:8080/Forbidden' and e['http_status']==403 and e['observation']=='status_recorded' for e in proxy),
        'dns_only_has_no_proxy_match':not any(e['host_key']=='quiet.lab.test' for e in proxy),
        'similar_host_observed_but_unmatched':any(e['host_key']=='portal.lab.test.evil.lab.test' for e in report['evidence']['proxy']['events']) and not any(e['host_key']=='portal.lab.test.evil.lab.test' for e in proxy),
        'exact_rule_present':any(m['rule']=='proxy_url_exact_v1' for m in report['matches']),
    }
    return dict(passed=all(checks.values()),checks=checks,
                note='Controlled benign lab; no malware execution. DNS count can vary with capture behavior.')

if __name__=='__main__':
    path=Path(sys.argv[1]); result=verify(json.loads(path.read_text()))
    with path.with_name('validation.json').open('x') as stream: json.dump(result,stream,indent=2)
    for name,passed in result['checks'].items(): print(('PASS' if passed else 'FAIL')+' '+name)
    raise SystemExit(0 if result['passed'] else 1)
