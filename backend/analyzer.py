import re
import urllib.parse
import tldextract
from nltk.tokenize import word_tokenize
from nltk.corpus import stopwords
import string

# Trusted domains for sender reputation
TRUSTED_DOMAINS = {
    'paypal.com', 'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
    'facebook.com', 'twitter.com', 'linkedin.com', 'github.com', 'netflix.com',
    'bank.com', 'bankofamerica.com', 'chase.com', 'wellsfargo.com', 'citibank.com',
    'instagram.com', 'dropbox.com', 'adobe.com', 'salesforce.com', 'zoom.us',
}

# Suspicious TLDs
SUSPICIOUS_TLDS = {
    'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'top', 'loan', 'click',
    'download', 'win', 'stream', 'racing', 'party', 'gdn', 'bid', 'accountant',
    'review', 'faith', 'date', 'cricket', 'science', 'men', 'work', 'ninja',
}

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
    'buff.ly', 'short.link', 'rb.gy', 'cutt.ly',
}

PHISHING_KEYWORDS = {
    # Urgency
    'urgent': 3, 'immediately': 3, 'act now': 4, 'limited time': 3,
    'expires': 2, 'expiring': 2, 'deadline': 2, 'last chance': 3,
    'final notice': 4, 'account will be closed': 5, 'suspended': 3,
    
    # Actions
    'verify': 2, 'verify now': 4, 'confirm your': 3, 'update your': 2,
    'validate': 2, 'reactivate': 3, 'click here': 2, 'click below': 2,
    'log in now': 3, 'sign in': 1,
    
    # Threats
    'unauthorized access': 4, 'suspicious activity': 3, 'unusual activity': 3,
    'your account has been': 4, 'your account was': 4, 'compromised': 4,
    'blocked': 2, 'locked': 2, 'disabled': 2, 'terminated': 3,
    
    # Credentials / Personal info
    'password': 2, 'username': 2, 'social security': 5, 'credit card': 3,
    'bank account': 3, 'billing information': 3, 'payment information': 3,
    'personal information': 2,
    
    # Rewards / Scam
    'congratulations': 2, 'winner': 2, 'won': 1, 'prize': 2, 'reward': 2,
    'free gift': 3, 'lottery': 3, 'inheritance': 4, 'million dollars': 5,
    
    # Generic
    'dear customer': 2, 'dear user': 2, 'dear account holder': 3,
    'do not ignore': 3, 'failure to respond': 4,
}

class PhishingAnalyzer:
    def __init__(self):
        try:
            self.stop_words = set(stopwords.words('english'))
        except:
            self.stop_words = set()

    def analyze(self, subject='', body='', sender=''):
        reasons = []
        score_breakdown = {}
        total_score = 0

        # 1. Keyword analysis on subject + body
        full_text = f"{subject} {body}".lower()
        keyword_score, keyword_hits = self._check_keywords(full_text)
        if keyword_hits:
            reasons.extend([f'Phishing keyword: "{kw}"' for kw in keyword_hits[:4]])
        score_breakdown['keywords'] = min(keyword_score, 40)
        total_score += score_breakdown['keywords']

        # 2. URL analysis
        urls = self._extract_urls(body + ' ' + subject)
        url_score = 0
        for url in urls[:5]:
            u_result = self.analyze_url(url)
            url_score += u_result['score']
            reasons.extend([f"URL: {r}" for r in u_result['flags']])
        score_breakdown['urls'] = min(url_score, 30)
        total_score += score_breakdown['urls']

        # 3. Sender analysis
        sender_score, sender_flags = self._check_sender(sender)
        reasons.extend(sender_flags)
        score_breakdown['sender'] = sender_score
        total_score += score_breakdown['sender']

        # 4. Structural signals
        struct_score, struct_flags = self._check_structure(subject, body)
        reasons.extend(struct_flags)
        score_breakdown['structure'] = struct_score
        total_score += score_breakdown['structure']

        # Normalize to 0-100
        risk_score = min(int(total_score), 100)

        if risk_score >= 70:
            classification = 'PHISHING'
        elif risk_score >= 40:
            classification = 'SUSPICIOUS'
        else:
            classification = 'SAFE'

        return {
            'risk_score': risk_score,
            'classification': classification,
            'reasons': list(dict.fromkeys(reasons)),  # deduplicate
            'score_breakdown': score_breakdown,
            'urls_found': urls,
        }

    def _check_keywords(self, text):
        score = 0
        hits = []
        for keyword, weight in PHISHING_KEYWORDS.items():
            if keyword in text:
                score += weight
                hits.append(keyword)
        return score, hits

    def _extract_urls(self, text):
        pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        return re.findall(pattern, text)

    def analyze_url(self, url):
        flags = []
        score = 0

        try:
            parsed = urllib.parse.urlparse(url)
            ext = tldextract.extract(url)
            domain = f"{ext.domain}.{ext.suffix}"
            hostname = parsed.netloc.lower()

            # IP-based URL
            if re.match(r'\d+\.\d+\.\d+\.\d+', hostname):
                flags.append('IP-based URL (no domain name)')
                score += 20

            # Suspicious TLD
            if ext.suffix in SUSPICIOUS_TLDS:
                flags.append(f'Suspicious TLD: .{ext.suffix}')
                score += 15

            # URL shortener
            if domain in URL_SHORTENERS:
                flags.append('URL shortener detected')
                score += 10

            # Lookalike domain (trusted brand in URL but different domain)
            for trusted in TRUSTED_DOMAINS:
                trusted_name = trusted.split('.')[0]
                if trusted_name in hostname and domain != trusted:
                    flags.append(f'Lookalike domain mimicking {trusted}')
                    score += 25
                    break

            # Excessive subdomains
            subdomain_parts = ext.subdomain.split('.') if ext.subdomain else []
            if len(subdomain_parts) > 2:
                flags.append('Excessive subdomains')
                score += 10

            # Suspicious keywords in URL
            suspicious_url_words = ['login', 'verify', 'secure', 'account', 'update', 'confirm', 'banking']
            for word in suspicious_url_words:
                if word in url.lower():
                    flags.append(f'Suspicious word in URL: "{word}"')
                    score += 5
                    break

            # Long URL
            if len(url) > 100:
                flags.append('Unusually long URL')
                score += 5

            # HTTPS check
            if not url.startswith('https'):
                flags.append('Non-HTTPS link')
                score += 8

        except Exception as e:
            flags.append('Malformed URL')
            score += 10

        return {
            'url': url,
            'flags': flags,
            'score': score,
            'is_suspicious': score > 10,
        }

    def _check_sender(self, sender):
        if not sender:
            return 0, []

        flags = []
        score = 0
        sender_lower = sender.lower()

        # Extract domain from email
        match = re.search(r'@([\w.-]+)', sender_lower)
        if not match:
            return 0, []

        sender_domain = match.group(1)
        ext = tldextract.extract(sender_domain)
        sender_root = f"{ext.domain}.{ext.suffix}"

        # Check lookalike vs trusted domains
        for trusted in TRUSTED_DOMAINS:
            trusted_name = trusted.split('.')[0]
            if trusted_name in sender_domain and sender_root != trusted:
                flags.append(f'Sender domain impersonates {trusted}')
                score += 25
                break

        # Suspicious TLD in sender
        if ext.suffix in SUSPICIOUS_TLDS:
            flags.append(f'Sender uses suspicious TLD: .{ext.suffix}')
            score += 15

        # Lots of hyphens or numbers in domain
        if sender_domain.count('-') > 2:
            flags.append('Sender domain has many hyphens')
            score += 8

        return min(score, 30), flags

    def _check_structure(self, subject, body):
        flags = []
        score = 0
        subject_lower = subject.lower()
        body_lower = body.lower()

        # ALL CAPS in subject
        words = subject.split()
        caps_words = [w for w in words if w.isupper() and len(w) > 2]
        if len(caps_words) >= 2:
            flags.append('Excessive caps in subject line')
            score += 5

        # Generic greeting
        generic_greetings = ['dear customer', 'dear user', 'dear member', 'dear account']
        for g in generic_greetings:
            if g in body_lower:
                flags.append('Generic impersonal greeting')
                score += 5
                break

        # Request for personal info
        info_requests = ['enter your password', 'provide your', 'send us your', 'submit your']
        for ir in info_requests:
            if ir in body_lower:
                flags.append('Requests personal/sensitive information')
                score += 10
                break

        # Urgency markers
        if any(x in subject_lower for x in ['urgent', 'immediately', 'action required', 'warning']):
            flags.append('Urgent language in subject line')
            score += 8

        return min(score, 20), flags
