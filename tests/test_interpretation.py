"""Evidence interpretation contracts, including misleading near-matches."""
import copy
from email.message import EmailMessage
import hashlib
import unittest
from unittest.mock import patch
from ioc_analyzer.core import extract
from ioc_analyzer.email_input import extract_eml
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.squid import parse_squid
from ioc_analyzer.unified import investigate
from ioc_analyzer.interpretation import build,for_report,pointer,MAX_INDICATORS,MAX_REFERENCES

DNS=b'{"ts":1,"uid":"a","id.orig_h":"192.0.2.1","query":"portal.example"}\n'
URL='https://portal.example/Login?Token=AbC'

def proxy(target=URL,result='TCP_MISS/200',method='GET'):
    return f'2.000 10 192.0.2.1 {result} 100 {method} {target} - HIER_DIRECT/203.0.113.1 text/html\n'.encode()

def report(text='portal.example',dns=DNS,access=None,**scope):
    return investigate(extract(text),parse_dns(dns) if dns is not None else None,parse_squid(access) if access is not None else None,**scope)

def codes(view):return {f['code']:f for f in view['findings']}

class InterpretationTests(unittest.TestCase):
    def test_dns_only_and_missing_proxy_are_scoped_observations(self):
        view=build(report())
        self.assertEqual(view['totals']['dns_only_indicators'],1)
        self.assertEqual(view['totals']['proxy_events'],0)
        self.assertIn('missing_proxy',{g['code'] for g in view['gaps']})
        self.assertIsNone(view['coverage'][1]['accepted_rows'])

    def test_multiple_rules_and_indicators_do_not_double_count_event(self):
        view=build(report(URL+' portal.example',dns=None,access=proxy()))
        self.assertEqual(view['totals']['matched_events'],1)
        self.assertEqual(view['totals']['matched_indicators'],2)
        self.assertEqual(codes(view)['full_url']['event_count'],1)
        self.assertEqual(codes(view)['host_only']['event_count'],1)
        self.assertTrue(all(row['event_count']==1 for row in view['indicators']))

    def test_query_case_difference_is_not_full_url(self):
        view=build(report(URL.replace('AbC','abc'),dns=None,access=proxy()))
        self.assertNotIn('full_url',codes(view))
        self.assertEqual(codes(view)['host_only']['event_count'],1)

    def test_port_difference_is_host_only(self):
        view=build(report('https://portal.example:8443/Login?Token=AbC',dns=None,access=proxy()))
        self.assertNotIn('full_url',codes(view));self.assertIn('host_only',codes(view))

    def test_connect_200_is_not_http_download_or_full_url(self):
        view=build(report(URL,dns=None,access=proxy('portal.example:443','TCP_TUNNEL/200','CONNECT')))
        self.assertIn('connect_host',codes(view))
        self.assertNotIn('http_2xx',codes(view));self.assertNotIn('full_url',codes(view))

    def test_proxy_denial_and_other_403_remain_separate(self):
        rows=proxy(result='TCP_DENIED/403')+proxy(result='TCP_MISS/403')
        view=build(report(URL,dns=None,access=rows))
        self.assertEqual(codes(view)['proxy_denied']['event_count'],1)
        self.assertEqual(codes(view)['http_403_without_denial']['event_count'],1)
        self.assertIn('origin attribution needs context',codes(view)['http_403_without_denial']['statement'])

    def test_denial_classification_does_not_become_http_success(self):
        view=build(report(URL,dns=None,access=proxy(result='TCP_DENIED/200')))
        self.assertIn('proxy_denied',codes(view));self.assertNotIn('http_2xx',codes(view))

    def test_repeated_rows_are_events_and_repeated_values_are_one_indicator(self):
        view=build(report('portal.example portal.example',dns=DNS+DNS))
        self.assertEqual(view['totals']['matched_events'],2)
        self.assertEqual(view['totals']['distinct_indicators'],1)
        self.assertEqual(view['indicators'][0]['occurrence_count'],2)
        self.assertEqual(view['indicators'][0]['event_count'],2)

    def test_time_exclusion_is_explained_without_deleting_evidence(self):
        saved=report(end='1970-01-01T00:00:00Z');before=copy.deepcopy(saved)
        view=build(saved)
        self.assertEqual(view['totals']['matched_events'],0)
        self.assertEqual(view['coverage'][0]['filtered_events'],1)
        self.assertIn('scope_filters',{g['code'] for g in view['gaps']})
        self.assertEqual(saved,before)

    def test_empty_source_and_absent_source_are_different(self):
        view=build(report(dns=b'',access=None))
        self.assertTrue(view['coverage'][0]['supplied'])
        self.assertEqual(view['coverage'][0]['accepted_rows'],0)
        self.assertFalse(view['coverage'][1]['supplied'])
        self.assertIsNone(view['coverage'][1]['accepted_rows'])

    def test_rejected_line_reference_resolves_to_original_diagnostic(self):
        saved=report(dns=DNS+b'not-json\n');view=build(saved)
        gap=next(g for g in view['gaps'] if g['code']=='rejected_dns')
        self.assertEqual(gap['count'],1)
        self.assertEqual(pointer(saved,gap['refs'][0]['path'])['raw_line'],'not-json\n')

    def test_skipped_attachment_is_not_counted_as_rejected_network_row(self):
        message=EmailMessage();message.set_content('portal.example');message.add_attachment(b'ignored.example',maintype='application',subtype='octet-stream',filename='file.bin')
        saved=investigate(extract_eml(message.as_bytes()),parse_dns(DNS))
        view=build(saved)
        self.assertEqual(view['totals']['attachment_parts_skipped'],1)
        self.assertEqual(view['totals']['rejected_rows'],0)
        self.assertIn('attachments_skipped',{g['code'] for g in view['gaps']})

    def test_header_only_is_excluded_rather_than_unmatched(self):
        saved=investigate(extract_eml(b'Subject: portal.example\n\nNo indicators.'),parse_dns(DNS))
        view=build(saved)
        self.assertEqual(view['indicators'][0]['local_state'],'excluded_header')
        self.assertEqual(view['totals']['matched_events'],0)

    def test_saved_scope_can_explicitly_include_unverified_headers(self):
        saved=investigate(extract_eml(b'Subject: portal.example\n\nNo indicators.'),parse_dns(DNS),include_headers=True)
        view=build(saved)
        self.assertEqual(view['totals']['matched_events'],1)
        self.assertIn('remain unverified',next(g for g in view['gaps'] if g['code']=='header_policy')['statement'])

    def test_hash_context_does_not_create_local_events_or_inherit_to_domain(self):
        saved=report('a'*64+' portal.example')
        saved['abusech']={'ThreatFox':dict(requested=True,results=[dict(indicator_type='sha256',indicator='a'*64,status='found',records=[{'observed_indicator':'portal.example','malware_printable':'ExampleFamily'}])])}
        view=build(saved);rows={item['kind']:item for item in view['indicators']}
        self.assertEqual(rows['sha256']['local_state'],'not_observable_in_logs')
        self.assertEqual(rows['sha256']['event_count'],0)
        self.assertEqual(rows['sha256']['provider_refs'][0]['provider'],'ThreatFox')
        self.assertEqual(rows['domain']['provider_refs'],[])
        self.assertEqual(view['totals']['matched_events'],1)

    def test_provider_only_positive_does_not_become_network_activity(self):
        saved=report('a'*64,dns=b'')
        saved['reputation']=dict(requested=True,results=[dict(indicator='a'*64,status='found',analysis_stats={'malicious':99})])
        view=build(saved)
        self.assertEqual(view['totals']['matched_events'],0)
        self.assertEqual(view['provider_summary'][0]['found'],1)
        self.assertIn('no_matches',codes(view))
        self.assertNotIn('risk_score',view)

    def test_provider_errors_not_found_and_found_are_distinct(self):
        saved=report('portal.example')
        saved['reputation']=dict(requested=True,results=[dict(indicator_type='domain',indicator='portal.example',status=status) for status in ('found','not_found','timeout')])
        view=build(saved);provider=view['provider_summary'][0]
        self.assertEqual((provider['found'],provider['not_found'],provider['unresolved']),(1,1,1))
        gap=next(g for g in view['gaps'] if g['code']=='unresolved_VirusTotal')
        self.assertEqual(gap['count'],1)

    def test_url_fragments_group_under_existing_matching_key(self):
        view=build(report(URL+'#one '+URL+'#two',dns=None,access=proxy()))
        self.assertEqual(view['totals']['distinct_indicators'],1)
        self.assertEqual(view['indicators'][0]['value'],URL)
        self.assertEqual(view['indicators'][0]['occurrence_count'],2)

    def test_indicator_limit_is_explicit_and_preserves_matched_rows(self):
        text=' '.join('host'+str(i)+'.example' for i in range(MAX_INDICATORS+1))
        dns=DNS.replace(b'portal.example',('host'+str(MAX_INDICATORS)+'.example').encode())
        saved=report(text,dns=dns);view=build(saved)
        self.assertEqual(view['totals']['distinct_indicators'],MAX_INDICATORS+1)
        self.assertEqual(len(view['indicators']),MAX_INDICATORS)
        self.assertEqual(view['indicators'][0]['value'],'host'+str(MAX_INDICATORS)+'.example')
        self.assertTrue(view['limits']['indicators_truncated'])
        self.assertEqual(len(saved['evidence']['observables']['occurrences']),MAX_INDICATORS+1)

    def test_reference_samples_do_not_shrink_counts(self):
        view=build(report(dns=DNS*(MAX_REFERENCES+3)))
        item=view['indicators'][0]
        self.assertEqual(item['event_count'],MAX_REFERENCES+3)
        self.assertEqual(len(item['event_refs']),MAX_REFERENCES)
        self.assertTrue(item['references_truncated'])

    def test_event_references_resolve_to_source_locations(self):
        saved=report(URL,dns=DNS,access=proxy());view=build(saved)
        for finding in view['findings']:
            for reference in finding['event_refs']:
                original=pointer(saved,reference['path'])['evidence']
                self.assertEqual(reference['line'],original['line'])
                self.assertEqual(reference['byte_start'],original['byte_start'])
                self.assertEqual(reference['byte_end'],original['byte_end'])

    def test_legacy_projection_is_pure_and_network_free(self):
        saved=report();before=copy.deepcopy(saved)
        with patch('socket.socket',side_effect=AssertionError('No network')):view,origin=for_report(saved)
        self.assertEqual(origin,'derived_from_saved_report')
        self.assertEqual(view['basis_report_id'],saved['report_id'])
        self.assertEqual(saved,before)

    def test_saved_interpretation_is_reused_without_rewriting(self):
        saved=report();saved['interpretation']=build(saved)
        result,origin=for_report(saved)
        self.assertEqual(origin,'saved');self.assertIs(result,saved['interpretation'])

    def test_no_observables_has_an_explicit_coverage_note(self):
        view=build(report('No observables here.'))
        self.assertEqual(view['totals']['distinct_indicators'],0)
        self.assertIn('no_observables',{g['code'] for g in view['gaps']})
