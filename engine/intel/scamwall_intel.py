#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""ScamWall domain-intelligence model.

Indexes ScamWall's own signed threat records into a calibrated classifier that
scores ANY domain -- including ones no feed lists yet (DGA, fresh phishing,
typosquats). This is the generalisation layer that complements ScamWall's
exact-match signed consensus; it does not replace it.

Derived from the Firebog pipeline architecture (char n-gram tfidf + lexical
features, grouped CV by eTLD+1, probability calibration, prior shift, FPR-bounded
threshold) but trained on ScamWall's indexed intelligence rather than external
hosts lists:
  positives = ScamWall malicious records (/var/lib/scamwall/records, or a dump)
  negatives = Tranco top sites (local file; no maintained block list involved)

Usage:
  scamwall_intel.py index   POS.csv BENIGN.csv   # build the labels DB from files
  scamwall_intel.py train                        # train + calibrate + save model
  scamwall_intel.py score   example.com ...       # human-readable
  scamwall_intel.py score --json example.com ...  # machine-readable
  scamwall_intel.py demo                          # offline synthetic self-test
Targets: FPR<=0.1%, recall>=85%, real-world prior 1%.
"""
import os, sys, re, io, csv, json, math, time, sqlite3, collections
import numpy as np, pandas as pd, joblib
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import StratifiedGroupKFold, GroupShuffleSplit
from sklearn.metrics import roc_auc_score, average_precision_score, log_loss
from sklearn.linear_model import LogisticRegression
from sklearn.isotonic import IsotonicRegression
try:
    import lightgbm as lgb; HAVE_LGB = True
except ImportError:
    from sklearn.ensemble import HistGradientBoostingClassifier; HAVE_LGB = False
try:
    import tldextract
    _EXT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except ImportError:
    _EXT = None

TFIDF_MAX = int(os.environ.get("SWI_TFIDF_MAX", "30000"))
NGRAM_MAX = int(os.environ.get("SWI_NGRAM_MAX", "5"))
MIN_DF    = int(os.environ.get("SWI_MIN_DF", "3"))
TRAIN_CAP = int(os.environ.get("SWI_TRAIN_CAP", "0"))   # 0 = use all; else cap per class
N_SPLITS  = int(os.environ.get("SWI_N_SPLITS", "5"))
DB = "scamwall-intel.db"; MODEL = "scamwall-intel.joblib"
TARGET_FPR, TARGET_RECALL, TRUE_PRIOR = 0.001, 0.85, 0.01
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}$")
LOCAL = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"}
SUSP_TLDS = {"xyz","top","tk","ml","ga","cf","gq","click","icu","work","zip","country","loan"}
BRANDS = ("paypal","apple","google","microsoft","amazon","netflix","facebook","bank","login","secure","verify","account","update","support")
NUMERIC = ["length","sld_length","label_count","subdomain_depth","max_label_len","digit_ratio","hyphen_count",
           "underscore_count","vowel_ratio","consonant_run","digit_run","entropy_sld","entropy_full",
           "has_punycode","susp_tld","brand_kw","is_ip_like","hex_like"]


def normalize(tok):
    t = tok.strip().lower().rstrip(".")
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0].split("?")[0].split(":")[0].lstrip("*.").lstrip("|").rstrip("^")
    return t if t not in LOCAL and DOMAIN_RE.match(t) else None


def init_db(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS labels(domain TEXT PRIMARY KEY, etld1 TEXT, label INT,
        origin TEXT, tier TEXT, category TEXT, source_count INT);
    """)


def split_domain(d):
    if _EXT:
        e = _EXT(d); return e.subdomain, e.domain, e.suffix, (e.registered_domain or d)
    p = d.split("."); return ".".join(p[:-2]), (p[-2] if len(p) > 1 else p[0]), p[-1], ".".join(p[-2:])


def entropy(s):
    if not s: return 0.0
    c = collections.Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def run(s, pred):
    best = cur = 0
    for ch in s:
        cur = cur + 1 if pred(ch) else 0; best = max(best, cur)
    return best


def feats(d):
    sub, sld, suf, e1 = split_domain(d); labels = d.split("."); letters = [c for c in sld if c.isalpha()]; n = len(sld) or 1
    return {"domain": d, "etld1": e1, "length": len(d), "sld_length": len(sld), "label_count": len(labels),
            "subdomain_depth": len(sub.split(".")) if sub else 0, "max_label_len": max(map(len, labels)),
            "digit_ratio": sum(c.isdigit() for c in sld) / n, "hyphen_count": sld.count("-"),
            "underscore_count": d.count("_"),
            "vowel_ratio": sum(c in "aeiou" for c in letters) / len(letters) if letters else 0.0,
            "consonant_run": run(sld, lambda c: c.isalpha() and c not in "aeiou"), "digit_run": run(sld, str.isdigit),
            "entropy_sld": entropy(sld), "entropy_full": entropy(d.replace(".", "")),
            "has_punycode": int(any(l.startswith("xn--") for l in labels)),
            "susp_tld": int(suf.split(".")[-1] in SUSP_TLDS), "brand_kw": int(any(b in d for b in BRANDS)),
            "is_ip_like": int(bool(re.fullmatch(r"[\d.]+", d))), "hex_like": int(bool(re.fullmatch(r"[a-f0-9]{12,}", sld)))}


def text_of(d):
    sub, sld, _, _ = split_domain(d)
    return f"^{sld}$ {sub.replace('.', ' ')}".strip()


def make_tfidf():
    return TfidfVectorizer(analyzer="char", ngram_range=(2, NGRAM_MAX), min_df=MIN_DF, max_features=TFIDF_MAX, sublinear_tf=True, dtype=np.float32)


def matrix(df, tf, fit=False):
    t = df["domain"].map(text_of)
    T = tf.fit_transform(t) if fit else tf.transform(t)
    return sparse.hstack([sparse.csr_matrix(df[NUMERIC].values.astype(np.float32)), T]).tocsr()


# ---------------------------------------------------------------------------
# Indexing: build the labels table from LOCAL files (no network, no hosts list)
#   positives CSV : "domain[,source_count]"   (ScamWall malicious records)
#   benign CSV    : tranco "rank,domain"  or  bare "domain"
# ---------------------------------------------------------------------------
def _read_positives(path):
    out = {}
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            parts = line.split(",")
            d = normalize(parts[0])
            if not d: continue
            sc = 1
            if len(parts) > 1:
                try: sc = max(1, int(parts[1]))
                except ValueError: sc = 1
            out[d] = max(sc, out.get(d, 0))
    return out


def _read_benign(path):
    out = set()
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            parts = line.split(",")
            cand = parts[1] if len(parts) == 2 and parts[0].isdigit() else parts[0]
            d = normalize(cand)
            if d: out.add(d)
    return out


def cmd_index(pos_path, ben_path):
    db = sqlite3.connect(DB); init_db(db); db.execute("DELETE FROM labels")
    pos = _read_positives(pos_path)
    print(f"index: {len(pos)} positive domains")
    rows = []
    for d, sc in pos.items():
        rows.append((d, split_domain(d)[3], 1, "scamwall", "green" if sc >= 2 else "blue", "malicious", sc))
    db.executemany("INSERT OR IGNORE INTO labels VALUES(?,?,?,?,?,?,?)", rows)
    blocked = set(pos); blocked_e = {split_domain(d)[3] for d in pos}
    ben = _read_benign(ben_path)
    print(f"index: {len(ben)} benign domains (pre-exclusion)")
    nb = 0
    brows = []
    for d in ben:
        if d in blocked or split_domain(d)[3] in blocked_e: continue
        brows.append((d, split_domain(d)[3], 0, "tranco", None, "benign", 0)); nb += 1
    db.executemany("INSERT OR IGNORE INTO labels VALUES(?,?,?,?,?,?,?)", brows)
    db.commit()
    print("label counts:", db.execute("SELECT label, COUNT(*) FROM labels GROUP BY label").fetchall())


class Platt:
    def fit(self, p, y): self.m = LogisticRegression(C=1e6).fit(self._z(p), y); return self
    def _z(self, p): p = np.clip(p, 1e-6, 1 - 1e-6); return np.log(p / (1 - p)).reshape(-1, 1)
    def predict(self, p): return self.m.predict_proba(self._z(p))[:, 1]
class Iso:
    def fit(self, p, y): self.m = IsotonicRegression(out_of_bounds="clip", y_min=1e-6, y_max=1 - 1e-6).fit(p, y); return self
    def predict(self, p): return self.m.predict(p)


def weights(df):
    w = np.ones(len(df), np.float32)
    w[(df.label == 1) & (df.tier == "green")] = 1.5
    w[(df.label == 1) & (df.source_count >= 2)] *= 1.5
    return w


_MAX_ROUNDS = int(os.environ.get("SWI_MAX_ROUNDS", "3000"))
_PATIENCE   = int(os.environ.get("SWI_PATIENCE", "100"))
_LR         = float(os.environ.get("SWI_LR", "0.05"))

def fit_model(X, y, w, Xv=None, yv=None, rounds=None, seed=42):
    if HAVE_LGB:
        P = dict(objective="binary", learning_rate=_LR, num_leaves=63, min_data_in_leaf=20, feature_fraction=0.5,
                 bagging_fraction=0.8, bagging_freq=1, lambda_l2=1.0, seed=seed, verbose=-1)
        d = lgb.Dataset(X, y, weight=w)
        if Xv is not None:
            m = lgb.train(P, d, _MAX_ROUNDS, valid_sets=[lgb.Dataset(Xv, yv, reference=d)], callbacks=[lgb.early_stopping(_PATIENCE, verbose=False)])
            return m, m.best_iteration
        return lgb.train(P, d, rounds or 300), rounds
    m = HistGradientBoostingClassifier(max_iter=rounds or (60 if TFIDF_MAX < 1000 else 300), learning_rate=0.1, early_stopping=False, random_state=seed)
    m.fit(X.toarray() if sparse.issparse(X) else X, y, sample_weight=w); return m, rounds


def predict(m, X):
    if HAVE_LGB: return m.predict(X)
    return m.predict_proba(X.toarray() if sparse.issparse(X) else X)[:, 1]


def threshold_for_fpr(y, p, target):
    neg = np.sort(p[y == 0])[::-1]; k = max(int(target * len(neg)), 0)
    return float(neg[k]) + 1e-9 if k < len(neg) else 1.0


def cmd_train(n_splits=None, seed=42):
    n_splits = n_splits or N_SPLITS
    db = sqlite3.connect(DB)
    df = pd.read_sql("SELECT * FROM labels", db)
    pos = df[df.label == 1]; neg = df[df.label == 0]
    if len(pos) == 0 or len(neg) == 0: sys.exit("labels table empty; run index first")
    if TRAIN_CAP and len(pos) > TRAIN_CAP: pos = pos.sample(TRAIN_CAP, random_state=seed)
    neg = neg.sample(min(len(neg), len(pos)), random_state=seed)
    df = pd.concat([pos, neg]).reset_index(drop=True)
    F = pd.DataFrame([feats(d) for d in df.domain]).drop(columns=["domain", "etld1"])
    df = pd.concat([df, F], axis=1)
    y, g, w = df.label.values, df.etld1.values, weights(df)
    oof = np.zeros(len(df)); iters = []
    for k, (tr, te) in enumerate(StratifiedGroupKFold(n_splits, shuffle=True, random_state=seed).split(df, y, g)):
        itr, iva = next(GroupShuffleSplit(1, test_size=0.1, random_state=seed + k).split(tr, groups=g[tr]))
        fi, vi = tr[itr], tr[iva]; tf = make_tfidf()
        Xf, Xv, Xt = matrix(df.iloc[fi], tf, True), matrix(df.iloc[vi], tf), matrix(df.iloc[te], tf)
        m, bi = fit_model(Xf, y[fi], w[fi], Xv, y[vi], seed=seed + k); iters.append(bi)
        oof[te] = predict(m, Xt)
        print(f"fold {k}: roc_auc={roc_auc_score(y[te], oof[te]):.4f} pr_auc={average_precision_score(y[te], oof[te]):.4f}")
    best_ll, CM, cal_scores = 9, None, None
    for name, M in (("platt", Platt), ("isotonic", Iso)):
        cs = np.zeros_like(oof)
        for fi, ei in StratifiedGroupKFold(5, shuffle=True, random_state=seed + 99).split(oof.reshape(-1, 1), y, g):
            cs[ei] = M().fit(oof[fi], y[fi]).predict(oof[ei])
        ll = log_loss(y, np.clip(cs, 1e-6, 1 - 1e-6)); print(f"calibrator {name}: logloss={ll:.4f}")
        if ll < best_ll: best_ll, CM, cal_scores = ll, M, cs
    cal = CM().fit(oof, y)
    thr = threshold_for_fpr(y, cal_scores, TARGET_FPR)
    pred_ = cal_scores >= thr; tpr, fpr = pred_[y == 1].mean(), pred_[y == 0].mean()
    prec = tpr * TRUE_PRIOR / (tpr * TRUE_PRIOR + fpr * (1 - TRUE_PRIOR) + 1e-12)
    print(f"\nOOF ROC-AUC {roc_auc_score(y, oof):.4f}  PR-AUC {average_precision_score(y, oof):.4f}")
    print(f"threshold@FPR<={TARGET_FPR:.3%}: t={thr:.4f}  recall={tpr:.3f}  FPR={fpr:.4f}  precision@{TRUE_PRIOR:.0%} prior={prec:.3f}")
    print(f"TARGET MET: {tpr >= TARGET_RECALL and fpr <= TARGET_FPR * 1.5}")
    tf = make_tfidf(); X = matrix(df, tf, True)
    rounds = int(np.mean([i for i in iters if i]) * 1.1) if HAVE_LGB and all(iters) else None
    final, _ = fit_model(X, y, w, rounds=rounds, seed=seed)
    meta = {"model": final, "tfidf": tf, "calibrator": cal, "threshold": thr,
            "train_prior": float(y.mean()), "true_prior": TRUE_PRIOR,
            "trained_at": int(time.time()), "n_pos": int((y == 1).sum()), "n_neg": int((y == 0).sum()),
            "oof_roc_auc": float(roc_auc_score(y, oof)), "recall_at_thr": float(tpr), "fpr_at_thr": float(fpr),
            "have_lgb": HAVE_LGB}
    joblib.dump(meta, MODEL)
    print("saved", MODEL)


def prior_shift(p, tp, rp):
    o = p / (1 - p + 1e-9) * ((rp / (1 - rp)) / (tp / (1 - tp))); return o / (1 + o)


def score(domains, path=None):
    b = joblib.load(path or MODEL); doms = [normalize(d) or d for d in domains]
    F = pd.DataFrame([feats(d) for d in doms]); X = matrix(F, b["tfidf"])
    p = b["calibrator"].predict(predict(b["model"], X))
    ps = prior_shift(np.clip(p, 1e-6, 1 - 1e-6), b["train_prior"], b["true_prior"])
    return [(d, float(a), float(s), bool(a >= b["threshold"])) for d, a, s in zip(doms, p, ps)]


def cmd_demo():
    global DB, MODEL, TFIDF_MAX
    import tempfile, os
    TFIDF_MAX = 300
    tmp = tempfile.mkdtemp(); DB = os.path.join(tmp, "demo.db"); MODEL = os.path.join(tmp, "demo.joblib")
    rng = np.random.default_rng(0); al = list("abcdefghijklmnopqrstuvwxyz0123456789")
    words = ["shop","news","mail","cloud","game","photo","music","bank","travel","food","sport","tech","learn","health"]
    ben = [f"{rng.choice(words)}{rng.choice(words)}.{rng.choice(['com','org','net'])}" for _ in range(1500)]
    mal = ["".join(rng.choice(al, rng.integers(10, 20))) + "." + rng.choice(["xyz","top","tk","com","net"]) for _ in range(1500)]
    mal += [f"secure-login-{rng.choice(words)}-{rng.integers(100,999)}.{rng.choice(['xyz','top','click'])}" for _ in range(300)]
    db = sqlite3.connect(DB); init_db(db)
    for d in set(mal): db.execute("INSERT OR IGNORE INTO labels VALUES(?,?,1,'scamwall','green','malicious',?)", (d, split_domain(d)[3], int(rng.integers(1, 3))))
    for d in set(ben): db.execute("INSERT OR IGNORE INTO labels VALUES(?,?,0,'tranco',NULL,'benign',0)", (d, split_domain(d)[3]))
    db.commit(); db.close()
    cmd_train(n_splits=3)
    for r in score(["secure-login-paypal-482.xyz", "shopphoto.com", "qkzjx8v2mwpl0a.top"]): print(r)


if __name__ == "__main__":
    a = sys.argv[1:] or ["demo"]
    if a[0] == "index" and len(a) == 3: cmd_index(a[1], a[2])
    elif a[0] == "train": cmd_train()
    elif a[0] == "score":
        js = "--json" in a; rest = [x for x in a[1:] if x != "--json"]
        res = score(rest)
        if js: print(json.dumps([{"domain": d, "score": round(p, 6), "shifted": round(s, 6), "block": blk} for d, p, s, blk in res]))
        else: [print(r) for r in res]
    elif a[0] == "demo": cmd_demo()
    else: print(__doc__)
