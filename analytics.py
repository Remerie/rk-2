import streamlit as st
from data import apply_filters, defaults, export_csv, kpis
from settings import controls, active_filters
from style import heading
from charts import DIMENSIONS, trend, distributions, attack_pie, top, world_map, bubble_heatmap, country_counts


def fmt(value):
    return f'{value:,}'.replace(',',' ')


def reset_quick():
    st.session_state['quick_revision'] += 1


def chart(fig,key):
    st.plotly_chart(fig,use_container_width=True,theme=None,key=key,config={'displaylogo':False,'responsive':True})


def card_chart(title,caption,fig,key):
    with st.container(border=True):
        st.subheader(title)
        st.caption(caption)
        chart(fig,key)


def render_analytics(df):
    heading('ANALYTICS','Аналитика CVE','Обзор записей, динамика, распределения и география по выбранным параметрам')
    base=st.session_state['saved_filters']
    subset=apply_filters(df,base)
    quick=defaults(subset['year'].unique())
    if not subset.empty:
        with st.expander('Дополнительные настройки аналитики'):
            st.button('Сбросить дополнительные фильтры',on_click=reset_quick)
            prefix=f"quick_{st.session_state['revision']}_{st.session_state['quick_revision']}"
            quick=controls(subset,quick,prefix,extra=True)
    active_filters(base,quick)
    filtered=apply_filters(subset,quick)
    metrics=kpis(filtered)
    st.caption(f'В выборке {fmt(len(filtered))} из {fmt(len(df))} исходных записей.')
    for col,(label,value) in zip(st.columns(3),[
        ('Всего записей CVE',fmt(metrics['incidents'])),
        ('Средний CVSS',f"{metrics['mean_cvss']:.2f}" if metrics['mean_cvss'] is not None else 'Нет данных'),
        ('Critical',fmt(metrics['critical']))]):
        with col:
            st.metric(label,value)
    for col,(label,value,help_text) in zip(st.columns(3),[
        ('Затронутые узлы',fmt(metrics['hosts']),'Затронутые хосты'),
        ('Эксплуатируемые',fmt(metrics['exploited']),'Статусы Exploited и Actively Exploited'),
        ('Эксплойт доступен',fmt(metrics['exploit_available']),'Количество строк с exploit_available = Yes.')]):
        with col:
            st.metric(label,value,help=help_text)
    if filtered.empty:
        st.warning('По заданным условиям записей нет. Измените или сбросьте фильтры.')
        return
    st.markdown('### Динамика и структура')
    with st.container(border=True):
        left,right=st.columns([3,1])
        with left:
            st.subheader('Динамика числа записей')
        with right:
            period=st.segmented_control('Детализация',['Год','Месяц'],default='Год',key='trend_granularity')
        chart(trend(filtered,period=='Месяц',sorted(set(base['years']) & set(quick['years']))),'trend')
    with st.container(border=True):
        st.subheader('Сравнительный анализ')
        labels=st.multiselect('Параметры сравнения',list(DIMENSIONS),default=['Критичность','Вектор атаки','Статус','Доступность эксплойта'],key='compare_dimensions')
        if labels:
            chart(distributions(filtered,labels),'distributions')
        else:
            st.info('Выберите один или несколько параметров сравнения')
    a,b=st.columns([1,1])
    with a:
        card_chart('Распределение по типам атак','Доля каждого типа в текущей выборке',attack_pie(filtered),'attack_pie')
    with b:
        card_chart('Топ-10 вендоров','По количеству записей',top(filtered,'vendor'),'top_vendors')
    card_chart('Топ-10 продуктов','Вендор и продукт, по количеству записей',top(filtered,'product'),'top_products')
    st.markdown('### География и отрасли')
    with st.container(border=True):
        st.subheader('География инцидентов')
        counts=country_counts(filtered)
        if counts['iso3'].notna().any():
            chart(world_map(filtered),'world_map')
        if counts['iso3'].isna().any():
            st.warning('На карте не отображаются страны без ISO-кода: '+', '.join(counts.loc[counts.iso3.isna(),'country']))
        with st.expander('Число записей по странам'):
            st.dataframe(counts[['country','incidents']],hide_index=True,use_container_width=True)
    st.markdown('### Детализация данных')
    with st.container(border=True):
        query=st.text_input('Поиск по CVE, вендору, продукту и другим полям',placeholder='Поиск',key='table_search').strip()
        table=filtered.drop(columns='year')
        if query:
            mask=table.astype(str).apply(lambda c:c.str.contains(query,case=False,regex=False,na=False)).any(axis=1)
            table=table.loc[mask]
        st.caption(f'Строк в таблице: {fmt(len(table))}. Сортировка доступна по заголовкам столбцов.')
        st.dataframe(table,hide_index=True,use_container_width=True,height=420,
                     column_config={'date':st.column_config.DateColumn('Дата',format='YYYY-MM-DD'),
                                    'cvss_score':st.column_config.NumberColumn('CVSS',format='%.1f')})
        st.download_button('Скачать CSV',data=export_csv(table),file_name='cve_filtered.csv',mime='text/csv',type='primary')
