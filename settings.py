import streamlit as st
from data import defaults, apply_filters
from style import heading

LABELS = {'attack_type':'Типы атак','severity':'Критичность','attack_vector':'Вектор атаки',
          'target_sector':'Отрасли','attacker_country':'Страны атакующих','status':'Статус',
          'vendor':'Вендоры','product':'Продукты'}


def options(df, field):
    vals = sorted(df[field].dropna().unique().tolist())
    if field == 'severity':
        return [v for v in ['Critical','High','Medium','Low','None','Unknown'] if v in vals] + [v for v in vals if v not in ['Critical','High','Medium','Low','None','Unknown']]
    return vals


def controls(df, initial, prefix, extra=False):
    years = sorted(int(y) for y in df['year'].unique())
    selected = [y for y in initial['years'] if y in years]
    contiguous = bool(selected) and selected == [y for y in years if min(selected)<=y<=max(selected)]
    mode = st.segmented_control('Способ выбора периода', ['Диапазон','Отдельные годы'],
              default='Диапазон' if contiguous else 'Отдельные годы', key=f'{prefix}_yearmode')
    if mode == 'Диапазон' and len(years) > 1:
        lo,hi = st.select_slider('Годы', options=years,
                    value=(min(selected),max(selected)) if selected else (years[0],years[-1]), key=f'{prefix}_range')
        chosen = [y for y in years if lo<=y<=hi]
    elif mode == 'Диапазон' and len(years)==1:
        chosen = years
        st.caption(f'Доступный год: {years[0]}')
    else:
        chosen = st.multiselect('Годы', years, default=selected, key=f'{prefix}_years')
    cvss = st.slider('Диапазон CVSS', 0.0, 10.0, tuple(initial['cvss']), 0.1, key=f'{prefix}_cvss')
    result = {**defaults(years), 'years':chosen, 'cvss':cvss}
    groups = [('attack_type','attack_vector','severity'), ('target_sector','attacker_country')]
    if extra:
        groups.append(('vendor','product'))
    for group in groups:
        cols = st.columns(len(group))
        for col, field in zip(cols,group):
            available = options(df,field)
            with col:
                result[field] = st.multiselect(LABELS[field], available,
                    default=[v for v in initial.get(field,[]) if v in available],
                    placeholder='Все', key=f'{prefix}_{field}')
    result['status'] = st.segmented_control('Статус уязвимости', options(df,'status'),
                  selection_mode='multi', default=[v for v in initial.get('status',[]) if v in options(df,'status')],
                  key=f'{prefix}_status', width='stretch') or []
    result['exploit_only'] = st.toggle('Актвность эксплойта', value=initial['exploit_only'],
                                      key=f'{prefix}_exploit')
    return result


def reset_settings(years):
    st.session_state['saved_filters'] = defaults(years)
    st.session_state['revision'] += 1
    st.session_state['notice'] = 'Настройки сброшены.'


def save_settings(filters):
    st.session_state['saved_filters'] = filters
    st.session_state['revision'] += 1
    st.session_state['notice'] = 'Настройки сохранены.'


def render_settings(df):
    heading('SETTINGS','Настройки анализа','Формирование выборки для создания отчета.')
    if notice := st.session_state.pop('notice',None):
        st.success(notice)
    revision = st.session_state['revision']
    with st.container(border=True):
        st.subheader('Параметры выборки')
        draft = controls(df,st.session_state['saved_filters'],f'base_{revision}')
    count = len(apply_filters(df,draft))
    st.caption(f'Предварительный результат: {count:,} записей из {len(df):,}.'.replace(',',' '))
    a,b,_ = st.columns([1.2,1.2,2])
    with a:
        if st.button('Сохранить настройки',type='primary',use_container_width=True):
            save_settings(draft)
            st.rerun()
    with b:
        st.button('Сбросить настройки',on_click=reset_settings,args=(sorted(df['year'].unique()),),use_container_width=True)
    st.info('После сохранения настроек перейдите в «Аналитика». Несохранённые изменения не применяются.')


def active_filters(base, quick):
    def description(f):
        return {'Годы': ', '.join(map(str,f['years'])) or 'Не выбраны',
                'CVSS': f"{f['cvss'][0]:.1f} – {f['cvss'][1]:.1f}",
                **{LABELS[k]: ', '.join(f.get(k,[])) or 'Все' for k in LABELS},
                'Доступность эксплойта': 'Только Yes' if f['exploit_only'] else 'Все'}
    with st.expander('Текущие активные фильтры'):
        st.caption('Результат — пересечение базовых и оперативных условий.')
        import pandas as pd
        a,b = description(base),description(quick)
        st.dataframe(pd.DataFrame({'Сохранённые':a,'Дополнительные':b}),use_container_width=True)
