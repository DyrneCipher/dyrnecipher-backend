"""
DyrneCipher Arcane Key V2 — Full Application Backend
User accounts, daily card, reading history, subscriptions, email, admin.
"""
from fastapi import FastAPI, Request, HTTPException, Depends, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import json, hashlib, time, sqlite3, secrets, os, re
from datetime import datetime, timedelta

# ─── CONFIG ───
DB_PATH = os.environ.get("DB_PATH", "/opt/data/dyrnecipher-backend/arcane_key.db")
SECRET_KEY = os.environ.get("SECRET_KEY", "dyrnecipher-secret-change-in-production")
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
FROM_EMAIL = os.environ.get("FROM_EMAIL", "readings@dyrnecipher.com")
STRIPE_KEY = os.environ.get("STRIPE_KEY", "")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
APP_URL = os.environ.get("APP_URL", "https://dyrnecipher.com")

app = FastAPI(title="DyrneCipher Arcane Key V2", version="2.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
security = HTTPBearer(auto_error=False)

# ─── DATABASE ───
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    return db

def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            name TEXT DEFAULT 'Seeker',
            tier TEXT DEFAULT 'free',
            stripe_customer_id TEXT,
            stripe_subscription_id TEXT,
            subscription_status TEXT DEFAULT 'inactive',
            subscription_ends_at TEXT,
            email_verified INTEGER DEFAULT 0,
            verification_token TEXT,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS readings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            reading_type TEXT DEFAULT 'quiz',
            question TEXT,
            answers_json TEXT,
            result_json TEXT,
            tier_at_time TEXT DEFAULT 'free',
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS daily_cards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            card_index INTEGER NOT NULL,
            card_name TEXT NOT NULL,
            card_meaning TEXT,
            drawn_date TEXT NOT NULL,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id),
            UNIQUE(user_id, drawn_date)
        );
        CREATE TABLE IF NOT EXISTS email_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            email_type TEXT NOT NULL,
            subject TEXT,
            sent_at TEXT DEFAULT (datetime('now')),
            status TEXT DEFAULT 'queued',
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS rate_limits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            request_count INTEGER DEFAULT 1,
            window_start TEXT DEFAULT (datetime('now')),
            UNIQUE(identifier, endpoint, window_start)
        );
        CREATE INDEX IF NOT EXISTS idx_readings_user ON readings(user_id);
        CREATE INDEX IF NOT EXISTS idx_daily_cards_user_date ON daily_cards(user_id, drawn_date);
        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
    """)
    db.commit()
    db.close()

init_db()

# ─── AUTH HELPERS ───
def hash_password(pw):
    salt = secrets.token_hex(16)
    return salt + "$" + hashlib.sha256((salt + pw).encode()).hexdigest()

def verify_password(pw, stored):
    if "$" not in stored:
        return False
    s, h = stored.split("$", 1)
    return hashlib.sha256((s + pw).encode()).hexdigest() == h

def create_token(uid):
    payload = f"{uid}:{time.time()}:{secrets.token_hex(8)}"
    sig = hashlib.sha256((payload + SECRET_KEY).encode()).hexdigest()[:16]
    return f"{payload}:{sig}"

def verify_token(token):
    try:
        parts = token.split(":")
        if len(parts) != 4:
            return None
        uid, ts, nonce, sig = parts
        payload = f"{uid}:{ts}:{nonce}"
        expected = hashlib.sha256((payload + SECRET_KEY).encode()).hexdigest()[:16]
        if sig != expected:
            return None
        if time.time() - float(ts) > 30 * 86400:
            return None
        return int(uid)
    except Exception:
        return None

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Authentication required")
    uid = verify_token(credentials.credentials)
    if not uid:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    db.close()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return dict(user)

# ─── EMAIL ───
def send_email(to, subject, body_html, body_text=""):
    if not SMTP_HOST or not SMTP_USER:
        with open("/tmp/dyrnecipher_email.log", "a") as f:
            f.write(f"\n{'='*60}\nTo: {to}\nSubject: {subject}\n{'='*60}\n{body_text or body_html}\n")
        return True
    try:
        import smtplib
        from email.mime.multipart import MIMEMultipart
        from email.mime.text import MIMEText
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = FROM_EMAIL
        msg["To"] = to
        if body_text:
            msg.attach(MIMEText(body_text, "plain"))
        msg.attach(MIMEText(body_html, "html"))
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(FROM_EMAIL, [to], msg.as_string())
        return True
    except Exception as e:
        print(f"Email failed: {e}")
        return False

def log_email(uid, email_type, subject, status="sent"):
    db = get_db()
    db.execute("INSERT INTO email_log (user_id, email_type, subject, status) VALUES (?,?,?,?)",
               (uid, email_type, subject, status))
    db.commit()
    db.close()

# ─── DAILY CARD DECK (78 cards) ───
DECK = [
    {"name":"0 The Fool","meaning":"Beginnings, innocence, spontaneity. The leap into the unknown. Not recklessness — trust."},
    {"name":"I The Magician","meaning":"Manifestation, resourcefulness, power. All tools available. The gap is between knowing and acting."},
    {"name":"II The High Priestess","meaning":"Intuition, the unconscious, mystery. The answer exists behind the veil. You already know."},
    {"name":"III The Empress","meaning":"Abundance, nurturing, creation. The fertile ground. What you're growing needs tending, not forcing."},
    {"name":"IV The Emperor","meaning":"Structure, authority, control. The framework that holds. Build it before you need it."},
    {"name":"V The Hierophant","meaning":"Tradition, conformity, spiritual wisdom. The system has knowledge. The question is whether it's yours."},
    {"name":"VI The Lovers","meaning":"Choice, union, values alignment. Not just love — the choice that defines what you stand for."},
    {"name":"VII The Chariot","meaning":"Willpower, determination, direction. Control through opposition. The reins are in your hands."},
    {"name":"VIII Strength","meaning":"Courage, patience, inner strength. The capacity is there. The fear is of your own power within the situation."},
    {"name":"IX The Hermit","meaning":"Solitude, introspection, guidance. The withdrawal that precedes clarity. The lantern shows one step."},
    {"name":"X The Wheel","meaning":"Cycles, fate, turning points. The wheel turns — you don't have to push it."},
    {"name":"XI Justice","meaning":"Fairness, truth, cause and effect. What you've set in motion is returning. Not punishment — accounting."},
    {"name":"XII The Hanged Man","meaning":"Surrender, new perspective, suspension. You're looking from the wrong angle, not the wrong place."},
    {"name":"XIII Death","meaning":"Transformation, endings, transition. The old form must dissolve. This is not loss — it's how the new enters."},
    {"name":"XIV Temperance","meaning":"Balance, patience, purpose. The alchemy of combining opposites. The middle path is integration."},
    {"name":"XV The Devil","meaning":"Bondage, materialism, shadow. The pattern recurs because it hasn't been named. Name it and the bondage breaks."},
    {"name":"XVI The Tower","meaning":"Upheaval, revelation, liberation. The structure built on false foundations falls. The fall is the correction."},
    {"name":"XVII The Star","meaning":"Hope, faith, renewal. The flow is real. The distrust is the old pattern trying to reassert control."},
    {"name":"XVIII The Moon","meaning":"Illusion, fear, anxiety. The path is unclear because the light is indirect. Trust the feeling, not the image."},
    {"name":"XIX The Sun","meaning":"Joy, success, vitality. The clarity after the storm. This is not naive optimism — it's earned clarity."},
    {"name":"XX Judgement","meaning":"Rebirth, inner calling, reckoning. The summons from within to become who you are."},
    {"name":"XXI The World","meaning":"Completion, integration, accomplishment. The cycle completes. The moment before the next beginning."},
    {"name":"Ace of Wands","meaning":"Creative spark, new initiative. The fire is lit. The question is what you build with it."},
    {"name":"Two of Wands","meaning":"Planning, first steps beyond comfort. The world is visible from here. The choice is whether to move toward it."},
    {"name":"Three of Wands","meaning":"Expansion, foresight, trade. The ships are coming. You've done the work. Now wait for what you set in motion."},
    {"name":"Four of Wands","meaning":"Celebration, home, harmony. The structure holds. This is the moment to acknowledge what's been built."},
    {"name":"Five of Wands","meaning":"Conflict, competition, friction. The struggle is real but not final. Is the fight worth the prize?"},
    {"name":"Six of Wands","meaning":"Victory, recognition, success. The public acknowledgment. Accept it. You earned it."},
    {"name":"Seven of Wands","meaning":"Defense, perseverance, maintaining position. The ground you've taken is worth holding."},
    {"name":"Eight of Wands","meaning":"Speed, movement, rapid change. Things are accelerating. The momentum is yours — direct it."},
    {"name":"Nine of Wands","meaning":"Resilience, persistence, last push. You're closer than you think. The finish is near."},
    {"name":"Ten of Wands","meaning":"Burden, responsibility, completion. You're carrying too much. The final stretch requires delegation or release."},
    {"name":"Page of Wands","meaning":"Enthusiasm, discovery, new direction. The spark of an idea. Follow it before the mind介入."},
    {"name":"Knight of Wands","meaning":"Energy, passion, impulsiveness. The charge. The fire drives — make sure it's aimed."},
    {"name":"Queen of Wands","meaning":"Confidence, social warmth, determination. The fire that draws others. Lead from warmth."},
    {"name":"King of Wands","meaning":"Vision, leadership, honor. The fire that structures. You see the path — walk it publicly."},
    {"name":"Ace of Cups","meaning":"New love, emotional opening, intuition. The cup is offered. The question is whether you'll drink."},
    {"name":"Two of Cups","meaning":"Connection, partnership, mutual attraction. Both cups are full — neither is pouring from emptiness."},
    {"name":"Three of Cups","meaning":"Friendship, community, celebration. The shared joy. This is not superficial — connection is a practice."},
    {"name":"Four of Cups","meaning":"Apathy, contemplation, withdrawal. The cup you're not seeing is the one being offered. Look up."},
    {"name":"Five of Cups","meaning":"Loss, grief, disappointment. The spilled cups are real. But the two that remain are also real. Turn around."},
    {"name":"Six of Cups","meaning":"Nostalgia, childhood, innocence. The past is calling. Is it a memory or a map?"},
    {"name":"Seven of Cups","meaning":"Choices, illusion, fantasy. The visions are many. Which one are you willing to build in the real world?"},
    {"name":"Eight of Cups","meaning":"Walking away, seeking deeper meaning. The cups are full but the thirst is elsewhere. The departure is the answer."},
    {"name":"Nine of Cups","meaning":"Contentment, satisfaction, wish fulfilled. The wish card. What you wanted is here. Enjoy it."},
    {"name":"Ten of Cups","meaning":"Happiness, family, emotional fulfillment. The rainbow card. This is not naive — it's the real thing."},
    {"name":"Page of Cups","meaning":"Creativity, intuition, new feelings. The fish in the cup. The unexpected message from the unconscious."},
    {"name":"Knight of Cups","meaning":"Romance, charm, imagination. The offer is real. Can the knight deliver what the letter promises?"},
    {"name":"Queen of Cups","meaning":"Compassion, intuition, emotional depth. Trust the feeling — it's more accurate than the analysis."},
    {"name":"King of Cups","meaning":"Emotional balance, diplomacy, wisdom. You can contain the feeling without being consumed by it."},
    {"name":"Ace of Swords","meaning":"Clarity, breakthrough, truth. The blade cuts through confusion. Handle the truth with care."},
    {"name":"Two of Swords","meaning":"Indecision, stalemate, blindfold. The choice is being avoided. Remove the blindfold — you already know."},
    {"name":"Three of Swords","meaning":"Heartbreak, sorrow, grief. The three wounds. They're real. Healing begins when you stop pretending."},
    {"name":"Four of Swords","meaning":"Rest, recuperation, contemplation. Not avoidance — the recovery that precedes the next action."},
    {"name":"Five of Swords","meaning":"Conflict, defeat, betrayal. The battle is over. Are you walking away or left behind?"},
    {"name":"Six of Swords","meaning":"Transition, moving on, journey. The crossing. The water behind is rougher than ahead. Keep going."},
    {"name":"Seven of Swords","meaning":"Deception, strategy, stealth. Are you the one sneaking or the one being snuck past?"},
    {"name":"Eight of Swords","meaning":"Restriction, imprisonment, victimhood. The bonds are loose. You can move. The prison is the belief."},
    {"name":"Nine of Swords","meaning":"Anxiety, nightmares, despair. The thoughts are not facts — they're fears wearing facts' clothing."},
    {"name":"Ten of Swords","meaning":"Rock bottom, betrayal, ending. The darkest moment. The sun is about to rise. The only way is up."},
    {"name":"Page of Swords","meaning":"Curiosity, communication, new ideas. Does the curiosity serve the work or distract from it?"},
    {"name":"Knight of Swords","meaning":"Action, impulsiveness, haste. The sword is sharp but the direction may not be. Aim before you ride."},
    {"name":"Queen of Swords","meaning":"Clarity, independence, directness. You see through the noise. Trust what you see."},
    {"name":"King of Swords","meaning":"Authority, intellect, judgment. Use the sword to cut through — not to wound."},
    {"name":"Ace of Pentacles","meaning":"New financial beginning, opportunity, seed. The coin is offered. Plant it in the right soil."},
    {"name":"Two of Pentacles","meaning":"Balance, adaptability, juggling. Are you managing or just surviving?"},
    {"name":"Three of Pentacles","meaning":"Collaboration, skill, craftsmanship. The work is recognized. You're not alone in this."},
    {"name":"Four of Pentacles","meaning":"Security, control, holding on. Are you protecting or hoarding?"},
    {"name":"Five of Pentacles","meaning":"Hardship, loss, isolation. The warmth is inside — you just can't see the door from where you're standing."},
    {"name":"Six of Pentacles","meaning":"Generosity, sharing, balance. Give without depleting. Receive without guilt."},
    {"name":"Seven of Pentacles","meaning":"Patience, investment, long-term view. The garden grows slowly. Is this the right garden?"},
    {"name":"Eight of Pentacles","meaning":"Skill development, craftsmanship, diligence. The mastery is in the repetition. Stay with it."},
    {"name":"Nine of Pentacles","meaning":"Abundance, self-sufficiency, refinement. The garden is yours. Acknowledge what you've grown."},
    {"name":"Ten of Pentacles","meaning":"Wealth, legacy, family, permanence. Not just money — the foundation that supports generations."},
    {"name":"Page of Pentacles","meaning":"Learning, opportunity, manifestation. The seed is in the ground. The learning is in the tending."},
    {"name":"Knight of Pentacles","meaning":"Reliability, routine, hard work. The progress is slow but real. Don't abandon the plow for the sword."},
    {"name":"Queen of Pentacles","meaning":"Nurturing, practical, abundance. You create the conditions for growth — in yourself and others."},
    {"name":"King of Pentacles","meaning":"Wealth, business, leadership, security. You've built something real. Does it serve you or do you serve it?"},
]

def get_daily_card(uid):
    today = datetime.utcnow().strftime("%Y-%m-%d")
    db = get_db()
    existing = db.execute("SELECT * FROM daily_cards WHERE user_id=? AND drawn_date=?", (uid, today)).fetchone()
    if existing:
        db.close()
        return dict(existing)
    seed = hashlib.sha256(f"{uid}:{today}:dyrnecipher-daily".encode()).hexdigest()
    idx = int(seed[:8], 16) % len(DECK)
    card = DECK[idx]
    db.execute("INSERT INTO daily_cards (user_id,card_index,card_name,card_meaning,drawn_date) VALUES (?,?,?,?,?)",
               (uid, idx, card["name"], card["meaning"], today))
    db.commit()
    db.close()
    return {"card_name": card["name"], "card_meaning": card["meaning"], "drawn_date": today}

# ─── READING ENGINE ───
SEPHIRAH = {
    "love":     {"name":"Netzach",  "number":7,"planet":"Venus",   "element":"Fire", "path_emotion":"Desire, longing, the pull toward connection"},
    "career":   {"name":"Hod",      "number":8,"planet":"Mercury", "element":"Air",  "path_emotion":"Intellect, strategy, the calculation of means"},
    "money":    {"name":"Chesed",   "number":4,"planet":"Jupiter", "element":"Water","path_emotion":"Expansion, security, the fear of lack"},
    "spiritual":{"name":"Binah",    "number":3,"planet":"Saturn",  "element":"Earth","path_emotion":"Structure, limitation, the container"},
    "blocked":  {"name":"Geburah",  "number":5,"planet":"Mars",    "element":"Fire", "path_emotion":"Severity, necessary destruction, the courage to break"},
    "decision": {"name":"Tiphareth","number":6,"planet":"Sun",     "element":"Air",  "path_emotion":"The center, the self, the choice that integrates"},
    "other":    {"name":"Malkuth",  "number":10,"planet":"Earth",  "element":"Earth","path_emotion":"The result, where everything lands"},
}
PATTERN_CARDS = {
    "same":   {"card":"XV The Devil",        "path":"Hod→Tiphareth",    "theme":"Bondage to pattern. It recurs because it hasn't been named, not because it can't be broken."},
    "decide": {"card":"II The High Priestess","path":"Kether→Tiphareth", "theme":"Hidden knowledge. The answer exists behind the veil. You already know."},
    "afraid": {"card":"VIII Strength",       "path":"Hod→Geburah",      "theme":"Tamed force. The capacity is there. The fear is of your own power within it."},
    "ended":  {"card":"XIII Death",         "path":"Netzach→Tiphareth","theme":"Transformation. The old form must dissolve. This is how the new enters."},
    "good":   {"card":"XVII The Star",       "path":"Yesod→Netzach",    "theme":"Grace. The flow is real. The distrust is the old pattern reasserting control."},
    "nothing":{"card":"X The Wheel",         "path":"Kether→Chokmah",   "theme":"The turn. External circumstances shifting because internal alignment has already changed."},
}
PSYCHOLOGICAL_DEPTH = {
    "better":     {"pattern":"The Emperor hidden. Structure built privately. The world hasn't seen it. The move is to make it visible."},
    "struggling": {"pattern":"The Chariot suppressed. You're controlling through force what would flow if you released the reins."},
    "transition": {"pattern":"Death-Fool axis. Between identities. The old self dissolved; the new one hasn't coalesced. This is gestation."},
    "powerful":   {"pattern":"The Magician unacknowledged. Tools, will, timing — all present. The gap is between knowing and acting from it."},
    "lost":       {"pattern":"The Hanged Man inverted. You're looking from the wrong orientation, not the wrong place."},
    "terrifying": {"pattern":"The Lovers understood. You're exactly where you should be. It terrifies because 'should be' historically meant sacrifice."},
}
SLEEP_RUNES = {
    "dagaz":{"name":"Dæg",  "oe":"day",       "meaning":"The door. Threshold. The opening you've been avoiding.",                  "type":"threshold"},
    "yr":   {"name":"Yr",   "oe":"bow_stave", "meaning":"The bow drawn. Discipline. The hand steady under pressure.",              "type":"discipline"},
    "rad":  {"name":"Rad",  "oe":"ride",      "meaning":"The journey. Movement. Not-knowing is not the obstacle — staying still is.", "type":"movement"},
    "nyd":  {"name":"Nyd",  "oe":"necessity", "meaning":"The thing you refuse to say. Coldness-as-armor, held in check by healing.",  "type":"speech"},
    "oh":   {"name":"Eh",   "oe":"bond",      "meaning":"Partnership. Love under will. The warmth that keeps severity honest.",    "type":"bond"},
    "algiz":{"name":"Algiz","oe":"protection", "meaning":"The elk. Protection that grows upward — alive, not defensive.",           "type":"protection"},
}
ELEMENTAL = {
    "fire": {"dx":"Burnout, impulsive action, friction without direction. The forge is empty.",         "frame":"fire"},
    "water":{"dx":"Emotional overflow, drowning in feeling. The river has no banks.",                    "frame":"water"},
    "air":  {"dx":"Overthinking, paralysis by analysis. The thought circles without landing.",           "frame":"air"},
    "earth":{"dx":"Stuck, resistant to change. The shelter-wall has become the prison.",                  "frame":"earth"},
    "chaos":{"dx":"All elements in conflict. The alchemical ferment before the gold. Pre-order, not disorder.", "frame":"chaos"},
    "void": {"dx":"Dissociation, numbness, the space between identities. Full of what hasn't formed yet.", "frame":"void"},
}
FEELINGS = {
    "frustrated":"The pleasure principle pushing against reality that won't yield. The drive hasn't been redirected — it's been suppressed.",
    "uncertain": "The ego caught between id and super-ego. The uncertainty is about the authority to choose, not the options.",
    "ready":     "The reality principle aligned with the drive. The moment when action becomes possible.",
    "grieving":  "Eros re-binding after Thanatos. The old attachment dissolves to make room for the new.",
    "building":  "Eros in its constructive mode. The energy is there — can the structure hold it?",
    "waiting":   "The oceanic feeling. The permeability before the boundary re-forms. The state where new meaning enters.",
}

# 42 practices (7 rune types x 6 elements)
_RA = {
    ("threshold","fire"):  "7 days: each morning, open a door — literally or figuratively. Write one sentence. Day 7: read all seven.",
    ("threshold","water"): "7 days: before sleep, hands in warm water 2 min. Ask: 'What am I holding?' Write one word. Day 7: the pattern is legible.",
    ("threshold","air"):   "7 days: write the same question daily, answer from a different position. Day 7: synthesize.",
    ("threshold","earth"): "7 days: build something physical daily. Notice what you build AND destroy. Day 7: the pattern beneath surfaces.",
    ("threshold","chaos"): "7 days: do one unplanned thing daily. Notice which produces the most aliveness. That's the direction.",
    ("threshold","void"):  "7 days: sit in silence 10 min each morning. When the mind says 'pointless,' note and release. Day 7: what emerged?",
    ("discipline","fire"): "7 days: same action at same time daily. Day 7: notice what fills the container.",
    ("discipline","water"):"7 days: review each day as someone else's journal. Three observations. Day 7: read all 21 as one text.",
    ("discipline","air"):  "7 days: write 10 min daily without stopping. No editing. Day 7: read the full flow.",
    ("discipline","earth"):"7 days: complete one deferred thing daily. The practice is in the completion.",
    ("discipline","chaos"):"7 days: hold two opposites daily without resolving. Day 7: which opposition is a complement?",
    ("discipline","void"): "7 days: write one true sentence each morning never said aloud. Day 7: read them as mirror.",
    ("movement","fire"):   "7 days: take a different route daily. Write one observation. Day 7: the broken path is the path.",
    ("movement","water"): "7 days: track where your attention actually flows. Map it. Day 7: the pattern is the practice.",
    ("movement","air"):   "7 days: read something outside your field daily. Notice what it activates.",
    ("movement","earth"): "7 days: move your body 20 min with intention. Notice what the body wants vs. resists.",
    ("movement","chaos"): "7 days: follow first impulse before mind intervenes. Record. Day 7: which served?",
    ("movement","void"):  "7 days: 5 min looking without naming. When mind names, release. Return to looking.",
    ("speech","fire"):     "7 days: say one true thing daily that you've been avoiding. To someone. Track which requires more fire.",
    ("speech","water"):   "7 days: tell one person one real thing about your day that isn't the headline. The small thing.",
    ("speech","air"):     "7 days: write one paragraph explaining your situation to someone from another country. Notice what you omit.",
    ("speech","earth"):   "7 days: say no to one thing or yes to one deferred thing. Track which is harder.",
    ("speech","chaos"):   "7 days: speak one sentence contradicting yesterday. Day 7: which contradiction is the truth?",
    ("speech","void"):    "7 days: speak one true sentence never spoken. Day 7: read them as liturgy.",
    ("bond","fire"):      "7 days: reach out to one person daily. Give connection, not take. Track who responds.",
    ("bond","water"):    "7 days: hand on heart 2 min daily. Ask: 'What am I protecting by staying closed?' One line.",
    ("bond","air"):      "7 days: write one-sentence letter to someone you're holding something toward. Don't send. Day 7: read all.",
    ("bond","earth"):    "7 days: touch something that matters for 1 min. Notice what arises. One word.",
    ("bond","chaos"):    "7 days: one kind thing daily without them knowing. Day 7: does giving deplete or feed you?",
    ("bond","void"):     "7 days: 5 min with someone without speaking. Just presence. Notice what silence holds.",
    ("protection","fire"):"7 days: set one boundary daily. A 'no.' Track which feel right vs. like walls.",
    ("protection","water"):"7 days: notice one place you leak energy. Name it. Day 7: protect the named place.",
    ("protection","air"): "7 days: question one assumption you're defending. Is this true or the story I'm protecting?",
    ("protection","earth"):"7 days: complete one boundary-creation daily. An unsend. A 'no.' Protection growing upward.",
    ("protection","chaos"):"7 days: notice one thing you're protecting that doesn't want protection. Who does it serve?",
    ("protection","void"): "7 days: spend 5 min in a space you made yours. Don't optimize. Just inhabit it.",
}

def calc_reading(answers):
    cat = answers.get("category","other")
    feel = answers.get("feeling","waiting")
    pat = answers.get("pattern","nothing")
    core = answers.get("core","transition")
    rune = answers.get("rune","nyd")
    elem = answers.get("element","air")
    s = SEPHIRAH.get(cat, SEPHIRAH["other"])
    p = PATTERN_CARDS.get(pat, PATTERN_CARDS["nothing"])
    d = PSYCHOLOGICAL_DEPTH.get(core, PSYCHOLOGICAL_DEPTH["transition"])
    r = SLEEP_RUNES.get(rune, SLEEP_RUNES["nyd"])
    e = ELEMENTAL.get(elem, ELEMENTAL["air"])
    practice = _RA.get((r["type"],elem), f"7 days: work with {r['name']}: {r['meaning']} Observe daily. Day 7: review.")
    layer1 = (f"**{s['name']} ({s['number']})** on the Tree of Life. {s['name']}={s['planet']}={s['element']}. "
              f"Path: {s['path_emotion']}.\n\nPattern: **{p['card']}** — {p['path']}. {p['theme']}")
    layer2 = (f"**Psycho-pattern:** {d['pattern']}\n\n**Beneath the question:** {FEELINGS.get(feel,'The feeling is the gateway, not the pattern.')}\n\n"
              f"The card: {p['theme']}\nThe {elem} excess: {e['dx']} This is what's driving the pattern.")
    layer3 = (f"**Governing rune:** {r['name']} — {r['meaning']}\n\n**Your 7-day practice:** {practice}\n\n"
              f"Element: {elem}. Diagnosis: {e['dx']} This practice addresses this specific imbalance.")
    return {"sephirah":s,"pattern":p,"psychological":d,"rune":r,"element":{"name":elem,"diagnosis":e},
            "layers":{"truth":layer1,"care":layer2,"speech":layer3}}

# ─── ROUTES ───
@app.get("/api/health")
def health():
    return {"status":"healthy","service":"arcane-key-v2","version":"2.1.0"}

@app.post("/api/auth/signup")
async def signup(req: Request):
    b = await req.json()
    email = b.get("email","").strip().lower()
    pw = b.get("password","")
    name = b.get("name","Seeker").strip()
    if not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
        raise HTTPException(400,"Valid email required")
    if len(pw) < 8:
        raise HTTPException(400,"Password must be 8+ characters")
    db = get_db()
    if db.execute("SELECT id FROM users WHERE email=?",(email,)).fetchone():
        db.close(); raise HTTPException(409,"Email already registered")
    vtoken = secrets.token_hex(32)
    cur = db.execute("INSERT INTO users (email,password_hash,name,verification_token) VALUES (?,?,?,?)",
                     (email, hash_password(pw), name, vtoken))
    uid = cur.lastrowid
    db.commit(); db.close()
    html = f'<div style="max-width:600px;margin:0 auto;font-family:Inter,sans-serif;color:#d0d6e0;background:#010102;padding:40px"><h1 style="color:#C9A84C">Welcome to DyrneCipher</h1><p style="font-size:15px;line-height:1.7">Your account is active. <a href="{APP_URL}" style="color:#C9A84C">Start your first reading →</a></p><p style="font-size:13px;color:#62666d;margin-top:24px">— Dyrne</p></div>'
    send_email(email,"Welcome to DyrneCipher",html,f"Welcome. Start at {APP_URL}")
    log_email(uid,"welcome","Welcome to DyrneCipher")
    token = create_token(uid)
    return {"token":token,"user":{"id":uid,"email":email,"name":name,"tier":"free"}}

@app.post("/api/auth/login")
async def login(req: Request):
    b = await req.json()
    email = b.get("email","").strip().lower()
    pw = b.get("password","")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
    db.close()
    if not user or not verify_password(pw, user["password_hash"]):
        raise HTTPException(401,"Invalid email or password")
    return {"token":create_token(user["id"]),"user":{"id":user["id"],"email":user["email"],"name":user["name"],"tier":user["tier"]}}

@app.get("/api/auth/me")
async def me(user: dict = Depends(get_current_user)):
    return {"user":{"id":user["id"],"email":user["email"],"name":user["name"],"tier":user["tier"],"created_at":user["created_at"]}}

@app.post("/api/quiz/submit")
async def quiz_submit(req: Request, user: dict = Depends(get_current_user)):
    b = await req.json()
    answers = b.get("answers",{})
    name = b.get("name", user.get("name","Seeker"))
    result = calc_reading(answers)
    tier = user.get("tier","free")
    if tier == "free":
        result["layers"]["care"] = "🔒 **Upgrade to Basic** to unlock the psychological depth layer. This is where the pattern meets the person."
        result["layers"]["speech"] = "🔒 **Upgrade to Basic** to unlock your 7-day practice. This is where knowing becomes doing."
    db = get_db()
    question = answers.get("category","general")
    db.execute("INSERT INTO readings (user_id,reading_type,question,answers_json,result_json,tier_at_time) VALUES (?,?,?,?,?,?)",
               (user["id"],"quiz",question,json.dumps(answers),json.dumps(result),tier))
    db.commit(); db.close()
    return {"name":name,"result":result,"tier":tier,"generated_at":time.time()}

@app.get("/api/daily")
async def daily(user: dict = Depends(get_current_user)):
    return {"card":get_daily_card(user["id"]),"tier":user.get("tier","free")}

@app.get("/api/readings")
async def readings(user: dict = Depends(get_current_user), limit: int = 20, offset: int = 0):
    db = get_db()
    rows = db.execute("SELECT id,reading_type,answers_json,result_json,tier_at_time,created_at FROM readings WHERE user_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                      (user["id"],limit,offset)).fetchall()
    total = db.execute("SELECT COUNT(*) as c FROM readings WHERE user_id=?",(user["id"],)).fetchone()["c"]
    db.close()
    out = []
    for r in rows:
        d = dict(r)
        d["answers"] = json.loads(d.pop("answers_json"))
        d["result"] = json.loads(d.pop("result_json"))
        out.append(d)
    return {"readings":out,"total":total,"limit":limit,"offset":offset}

@app.get("/api/subscription")
async def sub_status(user: dict = Depends(get_current_user)):
    return {"tier":user.get("tier","free"),"status":user.get("subscription_status","inactive"),"ends_at":user.get("subscription_ends_at")}

@app.post("/api/subscription/checkout")
async def checkout(req: Request, user: dict = Depends(get_current_user)):
    b = await req.json()
    tier = b.get("tier","basic")
    prices = {"basic":799,"pro":1499}
    if tier not in prices:
        raise HTTPException(400,"Invalid tier")
    if not STRIPE_KEY:
        return {"checkout_url":f"/pricing?simulated=true&tier={tier}","simulated":True}
    try:
        import stripe
        stripe.api_key = STRIPE_KEY
        session = stripe.checkout.Session.create(
            customer_email=user["email"],
            line_items=[{"price_data":{"currency":"gbp","product_data":{"name":f"DyrneCipher {tier.title()}"},"unit_amount":prices[tier],"recurring":{"interval":"month"}},"quantity":1}],
            mode="subscription",
            success_url=f"{APP_URL}/account?success=true",
            cancel_url=f"{APP_URL}/pricing?canceled=true",
        )
        return {"checkout_url":session.url}
    except Exception as e:
        raise HTTPException(500,f"Checkout failed: {e}")

@app.post("/api/subscription/webhook")
async def webhook(req: Request):
    if not STRIPE_WEBHOOK_SECRET:
        return {"status":"not-configured"}
    import stripe
    stripe.api_key = STRIPE_KEY
    body = await req.body()
    sig = req.headers.get("stripe-signature")
    try:
        event = stripe.Webhook.construct_event(body, sig, STRIPE_WEBHOOK_SECRET)
    except Exception:
        raise HTTPException(400,"Invalid signature")
    db = get_db()
    if event["type"] == "checkout.session.completed":
        s = event["data"]["object"]
        db.execute("UPDATE users SET tier='basic',stripe_subscription_id=?,subscription_status='active' WHERE email=?",
                   (s.get("subscription"),s.get("customer_email")))
    elif event["type"] == "customer.subscription.updated":
        sub = event["data"]["object"]
        status = sub["status"]
        if status == "active":
            db.execute("UPDATE users SET subscription_status='active',subscription_ends_at=? WHERE stripe_subscription_id=?",
                       (datetime.fromtimestamp(sub["current_period_end"]).isoformat(),sub["id"]))
        else:
            db.execute("UPDATE users SET subscription_status=?,tier='free' WHERE stripe_subscription_id=?",(status,sub["id"]))
    elif event["type"] == "customer.subscription.deleted":
        db.execute("UPDATE users SET subscription_status='inactive',tier='free' WHERE stripe_subscription_id=?",(event["data"]["object"]["id"],))
    db.commit(); db.close()
    return {"status":"ok"}

@app.get("/api/admin/stats")
async def admin(user: dict = Depends(get_current_user)):
    admins = ["brandon@dyrne.com","admin@dyrnecipher.com"]
    if user["email"] not in admins:
        raise HTTPException(403,"Admin only")
    db = get_db()
    tu = db.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
    tr = db.execute("SELECT COUNT(*) as c FROM readings").fetchone()["c"]
    tiers = {r["tier"]:r["c"] for r in db.execute("SELECT tier,COUNT(*) as c FROM users GROUP BY tier").fetchall()}
    rs = [dict(r) for r in db.execute("SELECT email,created_at FROM users ORDER BY created_at DESC LIMIT 10").fetchall()]
    rr = [dict(r) for r in db.execute("SELECT r.id,r.created_at,u.email FROM readings r JOIN users u ON r.user_id=u.id ORDER BY r.created_at DESC LIMIT 10").fetchall()]
    db.close()
    return {"total_users":tu,"total_readings":tr,"tier_breakdown":tiers,"recent_signups":rs,"recent_readings":rr}


# ─── HTML PAGE ROUTES ───

@app.get("/", response_class=HTMLResponse)
def quiz_page():
    return QUIZ_HTML

@app.get("/daily", response_class=HTMLResponse)
def daily_page(): return PAGE_DAILY

@app.get("/login", response_class=HTMLResponse)
def login_page(): return PAGE_LOGIN

@app.get("/signup", response_class=HTMLResponse)
def signup_page(): return PAGE_SIGNUP

@app.get("/account", response_class=HTMLResponse)
def account_page(): return PAGE_ACCOUNT

@app.get("/pricing", response_class=HTMLResponse)
def pricing_page(): return PAGE_PRICING


# ─── HTML TEMPLATES ───

QUIZ_HTML = open("/opt/data/dyrnecipher-backend/templates/quiz.html").read()
PAGE_DAILY = open("/opt/data/dyrnecipher-backend/templates/daily.html").read()
PAGE_LOGIN = open("/opt/data/dyrnecipher-backend/templates/login.html").read()
PAGE_SIGNUP = open("/opt/data/dyrnecipher-backend/templates/signup.html").read()
PAGE_ACCOUNT = open("/opt/data/dyrnecipher-backend/templates/account.html").read()
PAGE_PRICING = open("/opt/data/dyrnecipher-backend/templates/pricing.html").read()
