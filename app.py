"""PhishGuard - Phishing Awareness & Detection System (Streamlit UI).
Run with:  streamlit run app.py
"""
import streamlit as st
from detector import analyze_url, analyze_email
from content import QUIZ, RECOMMENDATIONS, LEARN, TIPS

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.hero{background:#0f2233;color:#fff;padding:2rem 2.2rem;border-radius:10px;border-left:8px solid #14b8a6;margin-bottom:1.2rem}
.hero h1{color:#fff;margin:0 0 .3rem 0;font-size:2.3rem}
.hero p{color:#cbd5e1;margin:0;font-size:1.05rem;max-width:60rem}
.verdict{border:2px solid;border-radius:10px;padding:1rem 1.3rem;margin:1rem 0}
.verdict .big{font-size:1.7rem;font-weight:700}
.verdict .score{float:right;font-size:1.1rem;font-weight:600;padding-top:.4rem}
.bar{height:10px;background:#e2e8f0;border-radius:5px;margin-top:.8rem;overflow:hidden}
.bar div{height:100%}
.card{border:1px solid #d5dde3;border-radius:8px;padding:.9rem 1rem;height:100%}
.card b{font-size:1.02rem}
[data-testid=stSidebar]{border-right:1px solid #d5dde3}
</style>
""", unsafe_allow_html=True)

PAGES = ["🏠 Home", "🔗 URL Detection", "✉️ Email Analysis", "🧠 Awareness Quiz", "📘 Learn", "🛡️ Safety Tips"]
COLORS = {"safe": "#16a34a", "warn": "#d97706", "danger": "#dc2626"}

if "page" not in st.session_state:
    st.session_state.page = PAGES[0]


def go(p):
    st.session_state.page = p


def put(key, val):
    st.session_state[key] = val


def verdict_box(r):
    c = COLORS[r["level"]]
    st.markdown(
        f"""<div class="verdict" style="border-color:{c};background:{c}14">
        <span class="score" style="color:{c}">Risk score: {r['score']}/100</span>
        <span class="big">{r['icon']} {r['verdict']}</span>
        <div class="bar"><div style="width:{r['score']}%;background:{c}"></div></div></div>""",
        unsafe_allow_html=True)


def clean(s):
    return str(s).replace("`", "'")


st.sidebar.title("🛡️ PhishGuard")
st.sidebar.radio("Navigate", PAGES, key="page")
st.sidebar.caption("Educational defensive tool. It uses simple rules, so treat results as guidance, not proof.")
page = st.session_state.page

# ------------------------------------------------------------------ HOME
if page == PAGES[0]:
    st.markdown("""<div class="hero"><h1>PhishGuard</h1>
    <p><b>Phishing Awareness &amp; Detection System.</b> Phishing is when attackers pose as a trusted
    bank, company or person to trick you into revealing passwords, OTPs or card details. Learn the signs,
    then check any suspicious link or message.</p></div>""", unsafe_allow_html=True)
    items = [("🔗 URL Detection", PAGES[1], "Scan a link for phishing traits and see why it scored the way it did."),
             ("✉️ Email / Message Analysis", PAGES[2], "Paste a message and get a list of red flags."),
             ("🧠 Phishing Awareness Quiz", PAGES[3], "Test yourself with 8 real-life scenarios."),
             ("🛡️ Safety Tips", PAGES[5], "Habits that keep you safe, and what to do after a click.")]
    for col, (title, target, desc) in zip(st.columns(4), items):
        with col:
            st.markdown(f'<div class="card"><b>{title}</b><br><span style="color:#475569">{desc}</span></div>',
                        unsafe_allow_html=True)
            st.button("Open", key="h_" + target, on_click=go, args=(target,), use_container_width=True)
    st.write("")
    st.button("📘 New to phishing? Start with the basics", on_click=go, args=(PAGES[4],))

# ------------------------------------------------------------------ URL
elif page == PAGES[1]:
    st.header("🔗 URL Phishing Detection")
    st.caption("The URL is analysed as text only. PhishGuard never visits the site.")
    examples = {"Phishing-style": "http://192.168.1.50/verify-bank-login",
                "Look-alike domain": "http://paypal.com.secure-verify.xyz/account/login?id=8471",
                "Normal site": "https://www.wikipedia.org"}
    st.write("Try an example:")
    for col, (name, u) in zip(st.columns(len(examples)), examples.items()):
        col.button(name, key="ex_" + name, on_click=put, args=("url_in", u), use_container_width=True)
    url = st.text_input("Enter a URL", key="url_in", placeholder="https://example.com/login")
    if st.button("Analyze URL", type="primary"):
        if not url.strip():
            st.warning("Enter a URL first.")
        else:
            r = analyze_url(url)
            if "error" in r:
                st.error(r["error"])
            else:
                verdict_box(r)
                left, right = st.columns([3, 2])
                with left:
                    st.subheader("Why this result?")
                    if r["reasons"]:
                        for pts, why in r["reasons"]:
                            st.markdown(f"- ⚠️ {why}  **(+{pts})**")
                        if len(r["reasons"]) >= 3:
                            st.markdown("- 🚩 **Multiple phishing indicators found together**")
                    else:
                        st.success("No phishing indicators were triggered.")
                    for g in r["good"]:
                        st.markdown(f"- ✅ {g}")
                with right:
                    st.subheader("Extracted features")
                    st.table({"Feature": list(r["features"].keys()),
                              "Value": [str(v) for v in r["features"].values()]})

# ------------------------------------------------------------------ EMAIL
elif page == PAGES[2]:
    st.header("✉️ Email / Message Analysis")
    samples = {
        "Phishing sample": "Dear Customer,\n\nURGENT: Your bank account has been suspended! You must verify your account "
                           "within 24 hours or legal action will be taken. Click here: http://secure-bank-verify.xyz/login "
                           "and enter your password and OTP.\n\nCongratulations, you have also won a cashback prize!!!",
        "Genuine sample": "Hi Riya,\n\nThe team meeting is moved to 3 PM tomorrow. The agenda is in the shared folder "
                          "on our company site https://www.wikipedia.org. See you there.\n\nThanks, Amit"}
    for col, (name, t) in zip(st.columns(4), samples.items()):
        col.button(name, key="es_" + name, on_click=put, args=("email_in", t), use_container_width=True)
    text = st.text_area("Paste the email or message", key="email_in", height=220)
    if st.button("Analyze message", type="primary"):
        if not text.strip():
            st.warning("Paste some text first.")
        else:
            r = analyze_email(text)
            verdict_box(r)
            st.subheader("Detected red flags")
            if not r["findings"]:
                st.success("No common phishing red flags were found. Stay careful with anything unexpected.")
            for f in r["findings"]:
                with st.expander(f"🚩 {f['category']}  (+{f['points']})", expanded=True):
                    for e in f["evidence"]:
                        st.markdown(f"- `{clean(e)}`")
            if r["links"]:
                st.subheader("Links found")
                for u, lr in r["links"]:
                    st.markdown(f"- `{clean(u)}` → {lr['icon']} {lr['verdict']} ({lr['score']}/100)")

# ------------------------------------------------------------------ QUIZ
elif page == PAGES[3]:
    st.header("🧠 Phishing Awareness Quiz")
    with st.form("quiz"):
        answers = [st.radio(f"**Q{i + 1}. {q['q']}**", q["options"], index=None, key=f"q{i}")
                   for i, q in enumerate(QUIZ)]
        done = st.form_submit_button("Submit answers", type="primary")
    if done:
        if None in answers:
            st.warning("Please answer every question before submitting.")
        else:
            score = sum(QUIZ[i]["options"].index(a) == QUIZ[i]["answer"] for i, a in enumerate(answers))
            pct = score / len(QUIZ)
            st.subheader(f"Your score: {score} / {len(QUIZ)}")
            st.progress(pct)
            for i, q in enumerate(QUIZ):
                ok = q["options"].index(answers[i]) == q["answer"]
                with st.expander(f"{'✅' if ok else '❌'} Q{i + 1}: {q['q']}"):
                    st.write(f"**Correct answer:** {q['options'][q['answer']]}")
                    st.write(q["why"])
            st.subheader("Recommendations")
            for tip in RECOMMENDATIONS["high" if pct >= 0.8 else "mid" if pct >= 0.5 else "low"]:
                st.markdown(f"- {tip}")
    if st.button("Retake quiz"):
        for i in range(len(QUIZ)):
            st.session_state.pop(f"q{i}", None)
        st.rerun()

# ------------------------------------------------------------------ LEARN
elif page == PAGES[4]:
    st.header("📘 Learn about phishing")
    for tab, (title, body) in zip(st.tabs(list(LEARN.keys())), LEARN.items()):
        with tab:
            st.subheader(title)
            st.markdown(body)

# ------------------------------------------------------------------ TIPS
else:
    st.header("🛡️ Safety Tips")
    for row in range(0, len(TIPS), 2):
        for col, (icon, title, desc) in zip(st.columns(2), TIPS[row:row + 2]):
            col.markdown(f'<div class="card"><b>{icon} {title}</b><br>{desc}</div>', unsafe_allow_html=True)
            col.write("")
    st.info("Clicked something suspicious? Open **Learn → After clicking a suspicious link** for the step-by-step checklist.")

st.divider()
st.caption("PhishGuard · ITCS working model · Educational use only")
