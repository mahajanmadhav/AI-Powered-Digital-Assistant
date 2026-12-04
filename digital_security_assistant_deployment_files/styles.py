CUSTOM_CSS = """
<style>
:root { --ink:#202522; --muted:#747b76; --forest:#234b3a; --sage:#e7eee8; --canvas:#f7f7f4; --surface:#fff; --line:#e4e7e3; --danger:#a7453d; --danger-bg:#f8e9e7; --amber:#8a641d; --amber-bg:#faf1dc; --safe:#3c6b50; --safe-bg:#e8f0e9; }
.stApp { background:var(--canvas); color:var(--ink); font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; }
.block-container { max-width:1180px; padding-top:3.25rem; padding-bottom:3rem; }
[data-testid="stSidebar"] { background:#fff; border-right:1px solid var(--line); }
[data-testid="stSidebar"] > div:first-child { padding-top:1.55rem; }
.brand { display:flex; gap:.7rem; align-items:center; padding:.1rem .55rem 1.25rem; margin-bottom:1rem; border-bottom:1px solid var(--line); }
.shield { width:29px; height:32px; display:grid; place-items:center; color:white; background:var(--forest); clip-path:polygon(50% 0,92% 16%,84% 78%,50% 100%,16% 78%,8% 16%); font-size:.86rem; }
.brand-name { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; font-weight:700; color:var(--ink); font-size:.94rem; line-height:1.15; }.brand-sub { color:var(--muted); font-size:.7rem; margin-top:.12rem; }
[data-testid="stSidebar"] .stRadio > label { display:none; }
[data-testid="stSidebar"] .stRadio [role="radiogroup"] { gap:.3rem; }
[data-testid="stSidebar"] .stRadio [data-testid="stMarkdownContainer"] p { font-size:.88rem; font-weight:600; color:#4d5550; }
[data-testid="stSidebar"] .stRadio label { padding:.42rem .56rem; border-radius:6px; }
[data-testid="stSidebar"] .stRadio label:has(input:checked) { background:var(--sage); }
h1,h2,h3 { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; color:var(--ink)!important; letter-spacing:-.035em; }
h1 { font-size:2rem!important; margin-bottom:.3rem!important; } h2 { font-size:1.15rem!important; margin-top:2.2rem!important; }
p,li { color:var(--muted); }.page-kicker { color:var(--forest); font-size:.72rem; font-weight:700; letter-spacing:.095em; text-transform:uppercase; margin-bottom:.45rem; }.lead { color:var(--muted); max-width:660px; line-height:1.65; margin:0 0 1.65rem; }
.metric { background:var(--surface); border:1px solid var(--line); border-radius:8px; padding:1.05rem 1.15rem; }.metric-label { color:var(--muted); font-size:.79rem; font-weight:600; }.metric-value { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; font-size:1.65rem; font-weight:700; color:var(--ink); margin-top:.35rem; }
.section-head { display:flex; align-items:baseline; justify-content:space-between; margin-top:2.45rem; margin-bottom:.7rem; }.section-head h2 { margin:0!important; }.section-note { color:var(--muted); font-size:.82rem; }
.workspace { background:var(--surface); border:1px solid var(--line); border-radius:8px; padding:1.25rem; margin-top:.8rem; }.privacy { background:var(--sage); color:#476150; padding:.65rem .78rem; border-radius:5px; font-size:.8rem; margin-top:.7rem; }
.assessment { border:1px solid var(--line); border-radius:8px; background:var(--surface); padding:1.35rem; margin-top:1.5rem; }.assessment-label { color:var(--muted); text-transform:uppercase; letter-spacing:.08em; font-size:.7rem; font-weight:700; }.assessment-title { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; font-size:1.4rem; color:var(--ink); margin:.25rem 0 .1rem; }.score { color:var(--forest); font-weight:700; font-size:1.15rem; }
.tag { display:inline-block; border-radius:4px; padding:.2rem .48rem; font-size:.74rem; font-weight:700; }.tag.no-obvious-warning-signs-found { color:var(--safe); background:var(--safe-bg); }.tag.potential-threat-detected { color:var(--danger); background:var(--danger-bg); }.tag.unable-to-complete-assessment { color:var(--amber); background:var(--amber-bg); }
.finding { border-top:1px solid var(--line); padding:.78rem 0; }.finding:first-child { border-top:0; }.finding-title { color:var(--ink); font-weight:600; font-size:.91rem; }.finding-detail { color:var(--muted); font-size:.86rem; margin-top:.16rem; }
.recommendation { background:#f4f7f4; border-left:3px solid var(--forest); padding:.9rem 1rem; margin-top:1rem; color:#405249; border-radius:2px; }.workflow { color:var(--muted); font-size:.87rem; padding:1rem 0; border-top:1px solid var(--line); border-bottom:1px solid var(--line); }.workflow b { color:var(--ink); }
.stButton>button { background:var(--forest); color:white; border:1px solid var(--forest); border-radius:6px; font-weight:600; padding:.53rem 1rem; }.stButton>button:hover { background:#193b2d; border-color:#193b2d; color:white; }.stTextInput input,.stTextArea textarea { border-color:#d8dcd7!important; border-radius:6px!important; background:#fff!important; }.stTabs [data-baseweb="tab-list"] { gap:1.2rem; border-bottom:1px solid var(--line); }.stTabs [data-baseweb="tab"] { padding:.65rem 0; font-weight:600; color:var(--muted); }.stTabs [aria-selected="true"] { color:var(--forest)!important; }.stTabs [data-baseweb="tab-highlight"] { background-color:var(--forest)!important; }
div[data-testid="stDataFrame"] { border:1px solid var(--line); border-radius:7px; overflow:hidden; }.stAlert { border-radius:6px; }
@media(max-width:700px) { .block-container { padding-top:2rem; padding-left:1rem; padding-right:1rem; } h1 { font-size:1.65rem!important; } }
</style>
"""
