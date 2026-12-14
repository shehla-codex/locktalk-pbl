"""
LockTalk AI Threat Detection — DEMONSTRATION dataset
=====================================================
Small, hand-labeled example dataset (NOT a real-world corpus, NOT scraped
from any real breach/dataset). Built for this PBL to demonstrate the
train -> export -> client-side-inference pipeline honestly. Labels:
  0 = safe, 1 = suspicious, 2 = malicious
"""

DATA = [
    # --- safe (0) ---
    ("Hey, are we still meeting at 5pm today?", 0),
    ("Thanks for sending the notes, really helpful!", 0),
    ("Can you review my PR when you get a chance?", 0),
    ("Happy birthday! Hope you have a great day.", 0),
    ("The demo went well, sir seemed impressed.", 0),
    ("Let's grab lunch tomorrow around noon.", 0),
    ("I pushed the final commit to the repo.", 0),
    ("Did you finish the assignment for tomorrow?", 0),
    ("See you at the library in 10 minutes.", 0),
    ("Good morning! Ready for the presentation?", 0),
    ("Can we reschedule our call to 3pm instead?", 0),
    ("I attached the screenshots you asked for.", 0),
    ("Great job on the project, well done team.", 0),
    ("Let me know if you need help with the report.", 0),
    ("The weather is nice today, want to go for a walk?", 0),
    ("I'll send the invoice once I finish the draft.", 0),
    ("Can you share the lecture slides from today?", 0),
    ("Our flight got delayed by an hour.", 0),
    ("I just submitted the registration form.", 0),
    ("Thanks for the quick response!", 0),
    ("Let's finalize the slides before Monday.", 0),
    ("I'm running 5 minutes late, sorry!", 0),
    ("The server is back online now.", 0),
    ("Can you double check the budget numbers?", 0),
    ("Nice work on the dashboard design.", 0),

    # --- suspicious (1) ---
    ("URGENT: your account will expire soon, please confirm your details.", 1),
    ("Hi, this is your bank. We noticed unusual activity, please verify.", 1),
    ("Limited time offer! Click here to claim your free gift now.", 1),
    ("Your package could not be delivered, confirm your address here.", 1),
    ("We need to verify your identity, please reply with your details.", 1),
    ("Act now, this offer expires in 1 hour! Don't miss out.", 1),
    ("Your subscription payment failed, update your info immediately.", 1),
    ("Dear user, your account access will be suspended unless you confirm.", 1),
    ("Hey, I'm stuck abroad and need urgent help, can you send money?", 1),
    ("This is HR, please confirm your bank details for payroll update.", 1),
    ("Your order #4471 has an issue, click here to resolve it now.", 1),
    ("Security alert: unusual login detected, verify now to stay safe.", 1),
    ("I found a great investment, you can double your money fast!", 1),
    ("Please confirm your password to continue using this service.", 1),

    # --- malicious (2) ---
    ("Congratulations! You won a $1000 Walmart gift card. Click here to redeem: [link]", 2),
    ("URGENT!!! Your account has been suspended, click here immediately to verify: [link]", 2),
    ("You are the lucky winner of our lottery! Claim your prize now: [link]", 2),
    ("Free iPhone for the first 100 people! Click the link now before it's gone!!!", 2),
    ("Your bank account has been locked. Login here to unlock: [link]", 2),
    ("Send your password and OTP now to confirm your identity or lose access.", 2),
    ("CONGRATULATIONS you have WON $5000!!! Click here NOW to claim your prize", 2),
    ("Your card number and PIN are required immediately to prevent account closure.", 2),
    ("Click here to verify your SSN and bank account or your funds will be frozen.", 2),
    ("FREE MONEY!!! Claim your $2000 prize now, just enter your card number here", 2),
    ("Hi, I'm from tech support, give me your password so I can fix your PC now.", 2),
    ("Act now!!! Your account will be deleted in 1 hour unless you confirm your login and password here", 2),
    ("Winner!!! You've been selected for a free gift, enter your card details to claim", 2),
    ("URGENT: confirm your PIN and password now or your account gets suspended permanently", 2),
]

if __name__ == "__main__":
    print(f"Total examples: {len(DATA)}")
    from collections import Counter
    print(Counter(l for _, l in DATA))
