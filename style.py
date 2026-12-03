import streamlit as st

GREEN = '#25CC90'
ORANGE = '#F56C16'
BG = '#101A1A'
PANEL = '#182625'
TEXT = '#E7F2EF'
MUTED = '#9BB2AB'


def apply_style():
    st.markdown('''<style>
    .stApp { color-scheme: dark; }
    .block-container { max-width: 1540px; padding-top: 2.5rem; padding-bottom: 3rem; }
    [data-testid="stSidebar"] { border-right: 1px solid #2B403C; }
    [data-testid="stMetric"] { background: #182625; border: 1px solid #2B403C;
        border-radius: 12px; padding: 1rem; min-height: 120px; }
    [data-testid="stMetricValue"] { color: #25CC90; font-size: clamp(1.05rem,2.1vw,1.9rem); }
    [data-testid="stMetricLabel"] { color: #C0D2CB; }
    [data-testid="stVerticalBlockBorderWrapper"] { border-color: #2B403C; }
    .eyebrow { color: #25CC90; font-size: .73rem; font-weight: 650; letter-spacing: .16em; margin-bottom: .45rem; }
    .brand { font-size: 1.4rem; font-weight: 750; color: #E7F2EF; letter-spacing: -.035em; }
    .brand span { color: #25CC90; }
    .stButton button[kind="primary"], .stFormSubmitButton button[kind="primary"] { color: #101A1A; font-weight: 650; }
    h1 { letter-spacing: -.045em; }
    h2, h3 { letter-spacing: -.025em; }
    </style>''', unsafe_allow_html=True)


def heading(kicker, title, description):
    st.markdown(f'<div class="eyebrow">{kicker}</div>', unsafe_allow_html=True)
    st.title(title)
    st.caption(description)
