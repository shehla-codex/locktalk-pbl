"""
Feature extraction for the LockTalk threat classifier.
IMPORTANT: this exact logic is re-implemented in JS (js/threat-detector.js)
so that client-side inference matches what the model was trained on.
"""
import re

URL_RE = re.compile(r"(https?://|www\.)", re.I)
URGENT_WORDS = ["urgent", "immediately", "act now", "expire", "suspend",
                "verify your", "confirm your", "right away", "act fast", "limited time"]
REWARD_WORDS = ["won", "winner", "congratulations", "free ", "gift card",
                "prize", "claim your", "lucky", "selected"]
CRED_WORDS = ["password", "otp", " pin", "ssn", "card number", "login",
              "bank account", "social security", "card details"]
CLICK_PHRASES = ["click here", "click the link", "follow this link", "enter your"]


def extract_features(text):
    t = text.lower()
    length = len(text)
    num_urls = len(URL_RE.findall(t)) + t.count("[link]")
    num_exclaim = text.count("!")
    num_digits = sum(c.isdigit() for c in text)
    has_money = 1 if ("$" in text or "money" in t or "cash" in t) else 0
    urgent_count = sum(t.count(w) for w in URGENT_WORDS)
    reward_count = sum(t.count(w) for w in REWARD_WORDS)
    cred_count = sum(t.count(w) for w in CRED_WORDS)
    letters = [c for c in text if c.isalpha()]
    caps_ratio = (sum(c.isupper() for c in letters) / len(letters)) if letters else 0.0
    has_click_phrase = 1 if any(p in t for p in CLICK_PHRASES) else 0
    return [length, num_urls, num_exclaim, num_digits, has_money,
            urgent_count, reward_count, cred_count, caps_ratio, has_click_phrase]


FEATURE_NAMES = ["length", "num_urls", "num_exclaim", "num_digits", "has_money",
                 "urgent_count", "reward_count", "cred_count", "caps_ratio", "has_click_phrase"]
