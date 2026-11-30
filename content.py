"""PhishGuard learning content (Person 1): quiz, education text, safety tips."""

QUIZ = [
    {"q": "An email says it is from your bank and asks for your OTP to 'verify your account'. What should you do?",
     "options": ["Reply with the OTP quickly so the account isn't blocked",
                 "Never share it; contact the bank through its official app or number",
                 "Share only the first three digits",
                 "Forward the email to friends to ask their opinion"],
     "answer": 1,
     "why": "No genuine bank ever asks for your OTP. Anyone who asks is trying to take over your account."},
    {"q": "Which URL is the most suspicious?",
     "options": ["https://www.paypal.com/signin", "https://accounts.google.com",
                 "http://paypal.com.secure-verify.xyz/login", "https://github.com/login"],
     "answer": 2,
     "why": "The real domain is 'secure-verify.xyz'. 'paypal.com' is only a subdomain used to fool you, and it uses HTTP."},
    {"q": "A website shows a padlock and https://. Does this guarantee it is safe?",
     "options": ["Yes, padlock means the site is verified as honest",
                 "No, it only means the connection is encrypted; phishing sites can have it too",
                 "Yes, but only on mobile", "No, HTTPS is never used by phishing sites"],
     "answer": 1,
     "why": "Encryption protects data in transit, not who you are talking to. Always check the domain name itself."},
    {"q": "You get an SMS: 'Congratulations! You won Rs 10,00,000. Claim within 1 hour.' What is this most likely?",
     "options": ["A genuine lottery", "A phishing / scam message", "A bank notification", "A software update"],
     "answer": 1,
     "why": "Unexpected prizes plus a tight deadline are classic signs of a scam designed to rush you."},
    {"q": "What is the safest way to check where a link goes before clicking?",
     "options": ["Click and see", "Hover over it (or long-press on mobile) and read the full address",
                 "Trust it if the text looks official", "Reply to the sender and ask"],
     "answer": 1,
     "why": "Link text can say anything. The real destination is shown in the preview address."},
    {"q": "You clicked a suspicious link and typed your password. What is the FIRST thing to do?",
     "options": ["Ignore it and hope nothing happens",
                 "Change that password immediately (from a trusted device) and enable 2-factor authentication",
                 "Delete your email account", "Restart your computer only"],
     "answer": 1,
     "why": "Speed matters. Change the password, turn on 2FA, check recent activity, and report the incident."},
    {"q": "'Spear phishing' refers to attacks that are...",
     "options": ["Sent to millions of random people", "Personalised for a specific person or organisation",
                 "Done only through phone calls", "Caused by computer viruses"],
     "answer": 1,
     "why": "Spear phishing uses personal details (name, job, colleagues) to look convincing."},
    {"q": "Which sender address is the biggest red flag?",
     "options": ["support@amazon.in", "no-reply@accounts.google.com",
                 "support@amaz0n-help.com", "hr@yourcompany.com"],
     "answer": 2,
     "why": "The zero replacing the 'o' and the extra '-help' show a look-alike domain, not the real Amazon."},
]

RECOMMENDATIONS = {
    "high": ["Great awareness. Keep applying the same habits.",
             "Share these tips with family, since they are often targeted too.",
             "Report phishing you receive to your provider or your national cybercrime portal."],
    "mid": ["Review the Learn and Safety Tips pages, especially the warning signs.",
            "Always check the real domain before entering any credentials.",
            "Turn on two-factor authentication for email and banking."],
    "low": ["Start with the Learn page: phishing is easier to spot once you know the pattern.",
            "Golden rule: no one legitimate asks for your password or OTP.",
            "When in doubt, do not click. Open the official app or website yourself.",
            "Enable two-factor authentication and use a password manager."],
}

LEARN = {
    "What is phishing?": """
**Phishing** is a cyber-attack where a criminal pretends to be a trusted company or person
(a bank, delivery service, employer) to trick you into giving away sensitive data such as
passwords, OTPs, card numbers, or into installing malware.

It works because it targets **people, not machines**: it uses fear, urgency, curiosity or greed.
""",
    "Types of phishing": """
- **Email phishing**: mass emails imitating well-known brands.
- **Spear phishing**: personalised messages aimed at one person or team.
- **Whaling**: spear phishing aimed at senior executives.
- **Smishing**: phishing by SMS or messaging apps.
- **Vishing**: phishing by phone call (fake bank or tech support agents).
- **Clone phishing**: a genuine email is copied and its link swapped for a malicious one.
- **Fake websites / QR phishing**: look-alike login pages, sometimes reached through QR codes.
""",
    "How attacks work": """
1. **Bait**: the attacker sends a message that looks real and creates urgency.
2. **Hook**: the victim clicks a link or opens an attachment.
3. **Fake page**: a look-alike site asks for a login, OTP or card details.
4. **Capture**: whatever is typed is sent to the attacker.
5. **Misuse**: the attacker logs in, steals money or data, or attacks others using the account.
""",
    "Common warning signs": """
- Urgent or threatening language ("Your account will be closed in 24 hours")
- Requests for passwords, OTP, PIN or card details
- Generic greetings such as "Dear customer"
- Sender address or link that doesn't match the real company domain
- Spelling and grammar mistakes
- Unexpected prizes, refunds or job offers
- Links using IP addresses, many subdomains, or long confusing addresses
- Unexpected attachments
""",
    "How to protect yourself": """
- Never share passwords or OTPs. Legitimate organisations do not ask.
- Check the real domain before typing credentials.
- Type the address yourself or use the official app instead of clicking links.
- Enable **two-factor authentication** on important accounts.
- Use a password manager and a unique password per site.
- Keep your browser, OS and antivirus updated.
- Report suspicious messages instead of ignoring them.
""",
    "After clicking a suspicious link": """
1. **Disconnect** from the internet if you downloaded anything.
2. **Do not enter** any details. If you already did, go to step 3 immediately.
3. **Change passwords** for affected accounts from a safe device.
4. **Enable 2FA** and log out of all other sessions.
5. **Contact your bank** if financial details were shared, and block cards if needed.
6. **Run a security scan** with updated antivirus software.
7. **Report** the message (to your IT team, email provider, or cybercrime helpline).
""",
}

TIPS = [
    ("🔍", "Check the domain", "Read the address from right to left. The real site is the part just before the first single slash."),
    ("🔒", "Guard OTPs and passwords", "No bank, company or support agent needs them. Ever."),
    ("⏱️", "Slow down", "Urgency is the attacker's tool. Pause before acting on any alarming message."),
    ("🧭", "Go direct", "Open the official app or type the website yourself rather than clicking a link."),
    ("🛡️", "Turn on 2FA", "Even if a password leaks, a second factor can stop the login."),
    ("🔑", "Use a password manager", "It fills passwords only on the correct domain, which helps expose fake sites."),
    ("📎", "Be careful with attachments", "Do not open unexpected .zip, .exe or macro-enabled documents."),
    ("📣", "Report it", "Reporting protects others. Tell your IT team, provider or cybercrime helpline."),
]
