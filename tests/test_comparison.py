"""Saved comparison semantics; original reports are never changed."""
import copy,unittest
from datetime import datetime,timezone
from uuid import uuid4
from ioc_analyzer.comparison import compare
from ioc_analyzer.core import extract
from ioc_analyzer.unified import investigate
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.squid import parse_squid

DNS=b'{"ts":1,"uid":"a","id.orig_h":"203.0.113.8","query":"portal.example"}\n'
PROXY=b'2.000 10 203.0.113.8 TCP_MISS/200 100 GET https://portal.example/Login?Token=AbC - HIER_DIRECT/203.0.113.9 text/html\n'
def row(message='https://portal.example/Login?Token=AbC',dns=DNS,proxy=PROXY,**scope):
    report=investigate(extract(message),parse_dns(dns) if dns is not None else None,parse_squid(proxy) if proxy is not None else None,**scope)
    return dict(id=uuid4(),created=datetime.now(timezone.utc),message_name='message.txt',message=message.encode(),dns=dns,proxy=proxy,report=report)

class ComparisonTests(unittest.TestCase):
    def test_identical_content_ignores_generation_metadata_and_preserves_originals(self):
        a=row();b=copy.deepcopy(a);b['id']=uuid4();b['report']['report_id']=str(uuid4());b['report']['generated_at']='2099-01-01T00:00:00Z'
        original=copy.deepcopy((a,b));out=compare(a,b)
        self.assertEqual(out['context'],'same');self.assertEqual(out['events']['counts']['unchanged'],2);self.assertEqual(out['indicators']['items'],[]);self.assertEqual((a,b),original)
    def test_scope_difference_is_visible_before_result_difference(self):
        out=compare(row(),row(start='1970-01-01T00:00:02Z'))
        self.assertEqual(out['context'],'different');self.assertEqual(out['events']['counts']['only_in_baseline'],1);self.assertEqual(out['events']['counts']['unchanged'],1)
        self.assertEqual(out['events']['items'][0]['reference']['path'],'/evidence/dns/events/0');self.assertEqual(out['coverage'][0]['selected']['filtered_events'],1)
    def test_source_positions_are_not_event_identity(self):
        a=row();b=row(dns=b'{"ts":0,"uid":"z","id.orig_h":"203.0.113.8","query":"unrelated.example"}\n'+DNS)
        out=compare(a,b);self.assertEqual(out['context'],'different');self.assertEqual(out['events']['counts']['unchanged'],2);self.assertEqual(out['events']['items'],[]);self.assertEqual(out['indicators']['items'],[])
    def test_duplicate_record_counts_are_preserved(self):
        out=compare(row(),row(dns=DNS+DNS))
        self.assertEqual(out['events']['counts'],dict(only_in_baseline=0,only_in_selected=1,unchanged=2));self.assertEqual(out['events']['items'][0]['reference']['event_index'],1)
    def test_same_index_different_content_is_not_shared(self):
        out=compare(row(),row(dns=DNS.replace(b'"ts":1',b'"ts":3')))
        self.assertEqual(out['events']['counts']['only_in_baseline'],1);self.assertEqual(out['events']['counts']['only_in_selected'],1);self.assertEqual(out['events']['counts']['unchanged'],1)
    def test_url_query_case_is_preserved(self):
        out=compare(row(),row(message='https://portal.example/Login?Token=abc'))
        self.assertEqual(out['indicators']['counts']['only_in_baseline'],1);self.assertEqual(out['indicators']['counts']['only_in_selected'],1)
        self.assertTrue(any(i['value'].endswith('Token=AbC') for i in out['indicators']['items']))
    def test_rule_change_explains_identical_event_totals(self):
        a=row();b=copy.deepcopy(a);b['report']['matches'][1]['rule']='proxy_host_exact_v1'
        out=compare(a,b);self.assertEqual(out['events']['items'],[])
        changed=next(item for item in out['indicators']['items'] if item['kind']=='url');self.assertIn('match_rules',changed['reasons']);self.assertEqual(changed['baseline']['matched_events'],changed['selected']['matched_events'])
    def test_missing_scope_is_unknown(self):
        a=row();b=copy.deepcopy(a);del b['report']['scope']['start']
        out=compare(a,b);self.assertEqual(out['context'],'unknown');self.assertEqual(out['scope'][0]['state'],'unknown')
    def test_equivalent_timezones_and_renamed_file(self):
        a=row(start='1970-01-01T00:00:00Z');b=row(start='1970-01-01T03:00:00+03:00');b['message_name']='renamed.txt'
        out=compare(a,b);self.assertEqual(out['context'],'same');self.assertTrue(out['inputs'][0]['name_changed']);self.assertFalse(out['inputs'][0]['changed'])
    def test_external_snapshot_never_creates_local_events(self):
        a=row();b=copy.deepcopy(a);b['report']['reputation']={'requested':True,'results':[{'status':'found','indicator':'portal.example'}]}
        out=compare(a,b);self.assertEqual(out['events']['items'],[]);self.assertEqual(out['indicators']['items'],[]);self.assertTrue(out['external'][0]['saved_context_changed']);self.assertEqual(out['context'],'same')
    def test_missing_source_and_unknown_count_not_zero(self):
        a=row(proxy=None);b=row();out=compare(a,b)
        self.assertIsNone(out['coverage'][1]['baseline']);self.assertTrue(out['inputs'][2]['changed'])
        del b['report']['summary']['sources']['proxy']['in_scope_events'];self.assertIsNone(compare(a,b)['coverage'][1]['selected']['in_scope_events'])
    def test_paging_retains_complete_counts_and_unique_refs(self):
        a=row();b=row(dns=DNS*62);pages=[compare(a,b,event_page=i) for i in range(3)]
        self.assertEqual(pages[0]['events']['total_rows'],61);self.assertEqual(len(pages[0]['events']['items']),25);self.assertEqual(len(pages[2]['events']['items']),11)
        refs=[r['reference']['path'] for page in pages for r in page['events']['items']];self.assertEqual(len(set(refs)),61);self.assertIsNone(pages[2]['events']['next_page'])
    def test_legacy_snapshot_without_interpretation(self):
        a=row();self.assertNotIn('interpretation',a['report']);self.assertEqual(compare(a,a)['events']['items'],[])
        a['report']={'report_type':'other'}
        with self.assertRaises(ValueError):compare(a,a)
    def test_header_eligibility_change_is_visible(self):
        a=row()
        for item in a['report']['evidence']['observables']['occurrences']:item['context']='header:from'
        b=copy.deepcopy(a);b['report']['scope']['include_headers']=True
        out=compare(a,b);self.assertTrue(all('eligibility' in item['reasons'] for item in out['indicators']['items']));self.assertEqual(out['context'],'different')
