import unittest
from email.message import EmailMessage
from unittest.mock import patch
from ioc_analyzer.email_input import extract_eml

class EmailTests(unittest.TestCase):
    def message(self):
        m = EmailMessage()
        m['From'] = 'sender@example.test'
        m['Authentication-Results'] = 'forged.example; spf=pass'
        m.set_content('hxxps://portal[.]example/Login?Token=AbC')
        return m
    def test_plain_and_headers(self):
        r = extract_eml(self.message().as_bytes())
        self.assertIn('https://portal.example/Login?Token=AbC', [x['normalized'] for x in r['occurrences']])
        self.assertTrue(all(x['trust']=='unverified_message_content' for x in r['headers']))
    def test_html_href_and_text(self):
        m=self.message()
        m.add_alternative('<a href="https://destination.example/a?x=1&amp;y=2">https://shown.example/</a><script>https://ignored.example/</script>',subtype='html')
        r=extract_eml(m.as_bytes())
        values=[x['normalized'] for x in r['occurrences']]
        self.assertIn('https://destination.example/a?x=1&y=2',values)
        self.assertIn('https://shown.example/',values)
        self.assertNotIn('https://ignored.example/',values)
    def test_decoded_provenance(self):
        r=extract_eml(self.message().as_bytes())
        sections={x['id']:x['text'] for x in r['sections']}
        for x in r['occurrences']:
            self.assertEqual(sections[x['section_id']][x['start']:x['end']], x['raw'])
    def test_base64(self):
        m=EmailMessage();m.set_content('https://encoded.example/',cte='base64')
        self.assertEqual(extract_eml(m.as_bytes())['occurrences'][0]['host'],'encoded.example')
    def test_attachment_skipped(self):
        m=self.message();m.add_attachment(b'https://attachment.example/', maintype='application',subtype='octet-stream',filename='test.bin')
        r=extract_eml(m.as_bytes())
        self.assertFalse(any(x['host']=='attachment.example' for x in r['occurrences']))
        self.assertTrue(any(x['reason']=='Attachment not analyzed' for x in r['issues']))
    def test_bad_charset(self):
        r=extract_eml(b'Content-Type: text/plain; charset=unknown-xyz\n\nhttps://fallback.example/')
        self.assertTrue(any('fallback' in x['reason'] for x in r['issues']))
    def test_network_disabled(self):
        with patch('socket.socket',side_effect=AssertionError('Network forbidden')):
            self.assertTrue(extract_eml(self.message().as_bytes())['occurrences'])
    def test_quoted_printable(self):
        m=EmailMessage();m.set_content('https://encoded.example/?a=1&b=2',cte='quoted-printable')
        self.assertEqual(extract_eml(m.as_bytes())['occurrences'][0]['normalized'], 'https://encoded.example/?a=1&b=2')
    def test_part_limit(self):
        with patch('ioc_analyzer.email_input.MAX_PARTS', 0), self.assertRaises(ValueError):
            extract_eml(self.message().as_bytes())
    def test_hash_of_original_bytes(self):
        import hashlib
        data=self.message().as_bytes()
        self.assertEqual(extract_eml(data)['artifact_sha256'],hashlib.sha256(data).hexdigest())
    def test_oversize(self):
        with self.assertRaises(ValueError):extract_eml(b'x'*(10*1024*1024+1))
    def test_nested_attachment(self):
        nested=EmailMessage();nested.set_content('https://nested.example/')
        m=self.message();m.add_attachment(nested)
        self.assertFalse(any(x['host']=='nested.example' for x in extract_eml(m.as_bytes())['occurrences']))

if __name__=='__main__':unittest.main()
