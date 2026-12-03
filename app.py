import streamlit as st
from auth import render_auth
from data import DATA_DIR, load_datasets, defaults
from style import apply_style
from settings import render_settings
from analytics import render_analytics

st.set_page_config(page_title='CVE Intelligence',page_icon='◈',layout='wide',initial_sidebar_state='expanded')
apply_style()


@st.cache_data(show_spinner=False)
def cached_datasets(signature):
    return load_datasets()


def signature():
    return tuple((p.name,p.stat().st_mtime_ns,p.stat().st_size) for p in sorted(DATA_DIR.glob('*.csv')))


def logout():
    st.session_state.clear()
    st.rerun()


if not st.session_state.get('user'):
    render_auth()
    st.stop()

try:
    df,issues=cached_datasets(signature())
except OSError:
    st.error('Не удалось получить доступ к каталогу CSV.')
    st.stop()

with st.sidebar:
    st.markdown('<div class="brand">Панель мониторинга аналитики</div>',unsafe_allow_html=True)
    st.caption('Информационная панель')
    st.divider()
    page=st.radio('Навигация',['Настройки','Аналитика'],key='nav',label_visibility='collapsed')
    st.divider()
    st.caption('Текущая учётная запись')
    st.text(st.session_state['user'])
    if st.button('Выйти',use_container_width=True):
        logout()

if issues:
    with st.expander('Предупреждения загрузки',expanded=True):
        for issue in issues:
            st.warning(issue)
if df.empty:
    st.error('Нет корректных данных. Проверьте каталог cve_datasets и формат CSV.')
    st.stop()

if 'saved_filters' not in st.session_state:
    st.session_state['saved_filters']=defaults(df['year'].unique())
    st.session_state['revision']=0
    st.session_state['quick_revision']=0
if page=='Настройки':
    render_settings(df)
else:
    render_analytics(df)
