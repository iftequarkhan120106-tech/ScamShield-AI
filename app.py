import os
import json
import google.generativeai as genai
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# ========== CONFIGURATION ==========
os.environ["GOOGLE_API_KEY"] = ""
genai.configure(api_key=os.environ["GOOGLE_API_KEY"])

PROFILES_FILE = 'scam_profiles.json'

# ========== MODEL AUTO-DETECTION ==========
def get_working_model():
    """Finds a model that actually works on your account."""
    try:
        for m in genai.list_models():
            if 'generateContent' in m.supported_generation_methods:
                if 'gemini' in m.name:
                    print(f"✅ Found working model: {m.name}")
                    return m.name
    except Exception as e:
        print(f"⚠️ Warning: Could not list models ({e}). Defaulting to gemini-1.5-flash")
    
    return 'gemini-1.5-flash'

ACTIVE_MODEL_NAME = get_working_model()

# ========== DATABASE FUNCTIONS ==========
def load_profiles():
    if not os.path.exists(PROFILES_FILE):
        return []
    try:
        with open(PROFILES_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except:
        return []

def save_profile(new_pattern):
    profiles = load_profiles()
    profiles.append(new_pattern)
    with open(PROFILES_FILE, 'w', encoding='utf-8') as f:
        json.dump(profiles, f, indent=4)

# ========== RULE-BASED FALLBACK ==========
def analyze_rule_based(message):
    """Rule-based scam detection (no API needed)"""
    msg_lower = message.lower()
    
    # Scam indicators
    scam_words = ['verify kyc', 'account blocked', 'click here immediately', 
                  'urgent', 'otp', 'suspended', 'bitcoin', 'gift card', 
                  'cvv', 'pin number', 'bank details', 'paytm', 'verify your account']
    
    sus_words = ['verify', 'confirm', 'click here', 'limited time', 'act now']
    sus_urls = ['.tk', '.ml', '-verify', 'bit.ly', 'tinyurl', 'paytm-verify']
    
    scam_count = sum(1 for w in scam_words if w in msg_lower)
    sus_count = sum(1 for w in sus_words if w in msg_lower)
    has_sus_url = any(u in msg_lower for u in sus_urls)
    
    if scam_count >= 2 or (scam_count >= 1 and has_sus_url):
        return jsonify({
            'verdict': 'SCAM',
            'risk_level': 'High',
            'reason': 'Multiple scam indicators detected: urgency tactics, suspicious links, requests for sensitive information.',
            'advice': 'DO NOT click any links or provide information. Delete this message and report as spam.'
        })
    elif scam_count >= 1 or sus_count >= 2:
        return jsonify({
            'verdict': 'SUSPICIOUS',
            'risk_level': 'Medium',
            'reason': 'Warning signs detected including pressure tactics or suspicious patterns.',
            'advice': 'Verify sender through official channels. Do not click links or share personal data.'
        })
    else:
        return jsonify({
            'verdict': 'SAFE',
            'risk_level': 'Low',
            'reason': 'No obvious scam indicators found.',
            'advice': 'Message appears safe, but always verify sender for important requests.'
        })

# ========== ROUTES ==========
@app.route('/')
def home():
    try:
        with open('index.html', 'r', encoding='utf-8') as f:
            return render_template_string(f.read())
    except FileNotFoundError:
        return "Error: index.html not found!", 404

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    message = data.get('message', '').strip()
    
    if not message:
        return jsonify({'error': 'No message provided'}), 400

    known_profiles = load_profiles()
    profiles_str = json.dumps(known_profiles)

    system_prompt = f"""
    You are ScamShield AI.
    
    KNOWN SCAM PROFILES DATABASE:
    {profiles_str}

    RULES:
    1. Check if the message matches any known profile above.
    2. LOGIC CHECK: Verified Sender + Unverified Link = SCAM.
    3. PSYCHOLOGY: Urgency, Fear, Greed.
    
    Respond in JSON only:
    {{
        "verdict": "SCAM" | "SUSPICIOUS" | "SAFE",
        "risk_level": "High" | "Medium" | "Low",
        "reason": "Why?",
        "advice": "What to do?"
    }}
    """

    try:
        # Use the auto-detected model
        model = genai.GenerativeModel(ACTIVE_MODEL_NAME)
        full_prompt = system_prompt + f"\n\nMessage to Analyze: '{message}'"
        
        response = model.generate_content(full_prompt)
        
        # Clean response
        ai_text = response.text.replace("```json", "").replace("```", "").strip()
        result = json.loads(ai_text)
        return jsonify(result)

    except Exception as e:
        print(f"⚠️ AI Error (using fallback): {e}")
        # FALLBACK TO RULE-BASED DETECTION
        return analyze_rule_based(message)

@app.route('/report', methods=['POST'])
def report_scam():
    data = request.get_json()
    scam_text = data.get('text')
    
    if scam_text:
        new_entry = {
            "pattern_name": "User Reported Scam",
            "indicators": scam_text[:50] + "...", 
            "risk": "HIGH"
        }
        save_profile(new_entry)
        return jsonify({'status': 'success'})
    
    return jsonify({'status': 'error'}), 400

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🛡️  ScamShield AI - Starting...")
    print(f"✅ Model: {ACTIVE_MODEL_NAME}")
    print(f"✅ Known Patterns: {len(load_profiles())}")
    print("="*60 + "\n")
    app.run(debug=True, port=5000)