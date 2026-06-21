from flask import Flask, request, jsonify
from flask_cors import CORS
import re
import urllib.parse
import tldextract
import json
from datetime import datetime
from analyzer import PhishingAnalyzer

app = Flask(__name__)
CORS(app)

analyzer = PhishingAnalyzer()

# In-memory scan history
scan_history = []

@app.route('/api/analyze', methods=['POST'])
def analyze_email():
    data = request.get_json()
    subject = data.get('subject', '')
    body = data.get('body', '')
    sender = data.get('sender', '')

    result = analyzer.analyze(subject=subject, body=body, sender=sender)
    
    # Store in history
    entry = {
        'id': len(scan_history) + 1,
        'timestamp': datetime.now().isoformat(),
        'subject': subject[:60] + ('...' if len(subject) > 60 else ''),
        'sender': sender,
        'risk_score': result['risk_score'],
        'classification': result['classification'],
    }
    scan_history.append(entry)
    
    return jsonify(result)


@app.route('/api/history', methods=['GET'])
def get_history():
    return jsonify(list(reversed(scan_history[-50:])))


@app.route('/api/stats', methods=['GET'])
def get_stats():
    total = len(scan_history)
    phishing = sum(1 for e in scan_history if e['classification'] == 'PHISHING')
    suspicious = sum(1 for e in scan_history if e['classification'] == 'SUSPICIOUS')
    safe = sum(1 for e in scan_history if e['classification'] == 'SAFE')
    
    return jsonify({
        'total': total,
        'safe': safe,
        'suspicious': suspicious,
        'phishing': phishing,
    })


@app.route('/api/analyze-url', methods=['POST'])
def analyze_url():
    data = request.get_json()
    url = data.get('url', '')
    result = analyzer.analyze_url(url)
    return jsonify(result)


if __name__ == '__main__':
    app.run(debug=True, port=5000)
