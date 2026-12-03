import json
from functools import lru_cache
from pathlib import Path
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots

GREEN = '#25CC90'
ORANGE = '#F56C16'
BG = '#101A1A'
PANEL = '#182625'
TEXT = '#E7F2EF'
MUTED = '#9BB2AB'
GRID = '#2B403C'
PALETTE = ['#25CC90','#248E79','#78D9BC','#397E94','#A2B8A7','#156E54','#8CE6C9',
           '#526F68','#4CABA5','#9DA8C8','#35634A','#B1CBB7','#678CA0','#40B77E',
           '#698A7E','#1F5964','#B4E2D6','#748A9A','#F56C16','#BFDF9A']
COUNTRIES = {'Iran':'IRN','Netherlands':'NLD','Ukraine':'UKR','Turkey':'TUR','Vietnam':'VNM',
             'India':'IND','South Korea':'KOR','USA':'USA','Indonesia':'IDN','Canada':'CAN',
             'UK':'GBR','Russia':'RUS','Germany':'DEU','Romania':'ROU','North Korea':'PRK',
             'France':'FRA','Brazil':'BRA','China':'CHN','Pakistan':'PAK','Nigeria':'NGA'}
DIMENSIONS = {'Критичность':'severity','Вектор атаки':'attack_vector','Статус':'status',
              'Доступность эксплойта':'exploit_available','Сложность атаки':'access_complexity',
              'Необходимые привилегии':'privileges_required','Взаимодействие пользователя':'user_interaction',
              'Влияние на конфиденциальность':'confidentiality_impact','Влияние на целостность':'integrity_impact',
              'Влияние на доступность':'availability_impact','Тип атаки':'attack_type',
              'Отрасль':'target_sector','Страна':'attacker_country'}


def polish(fig,height=360,**kwargs):
    fig.update_layout(template='plotly_dark', paper_bgcolor=PANEL,plot_bgcolor=PANEL,
                      font=dict(color=TEXT,size=12), height=height,
                      margin=dict(l=12,r=18,t=20,b=24),
                      hoverlabel=dict(bgcolor='#243A35',font_color=TEXT), **kwargs)
    fig.update_xaxes(gridcolor=GRID,zerolinecolor=GRID,linecolor=GRID)
    fig.update_yaxes(gridcolor=GRID,zerolinecolor=GRID,linecolor=GRID)
    return fig


def trend(df, monthly=False, selected_years=None):
    freq = 'MS' if monthly else 'YS'
    # Заполняем нулями периоды внутри выбранных лет, не включая невыбранные годы.
    years = sorted(df['year'].unique() if selected_years is None else selected_years)
    periods = pd.DatetimeIndex([p for y in years for p in pd.date_range(f'{y}-01-01',f'{y}-12-31',freq=freq)])
    counts = df.groupby(pd.Grouper(key='date',freq=freq)).size().reindex(periods,fill_value=0)
    # Не соединяем линией разрывы между непоследовательными годами.
    full = pd.date_range(periods.min(),periods.max(),freq=freq)
    counts = counts.reindex(full)
    fig = go.Figure(go.Scatter(x=counts.index,y=counts.values,mode='lines+markers',
                    line=dict(color=GREEN,width=3),marker=dict(size=5),fill='tozeroy',
                    fillcolor='rgba(37,204,144,0.12)',connectgaps=False,
                    hovertemplate='%{x|%m.%Y}: %{y:,} записей<extra></extra>' if monthly else '%{x|%Y}: %{y:,} записей<extra></extra>'))
    fig.update_xaxes(tickformat='%m.%Y' if monthly else '%Y',showgrid=False)
    fig.update_yaxes(title='Число записей',rangemode='tozero')
    return polish(fig,350)


def distributions(df, labels):
    fig = make_subplots(rows=len(labels),cols=1,subplot_titles=labels,vertical_spacing=min(.075, .23/len(labels)))
    for i,label in enumerate(labels,1):
        field = DIMENSIONS[label]
        counts = df[field].value_counts()
        for j,(value,n) in enumerate(counts.items()):
            percent = n/len(df)*100
            color = ORANGE if value in ('Critical','Actively Exploited') else PALETTE[j%18]
            fig.add_trace(go.Bar(x=[percent],y=[''],orientation='h',name=str(value),marker_color=color,
                marker_line=dict(color=PANEL,width=1),text=[str(value) if percent>=7 else ''],
                textposition='inside',insidetextanchor='middle',textfont=dict(color='#101A1A' if color in (GREEN,'#78D9BC','#8CE6C9','#A2B8A7','#B1CBB7','#B4E2D6','#9DA8C8',ORANGE) else TEXT,size=11),
                customdata=[[int(n)]],hovertemplate=f'{label}: {value}<br>%{{customdata[0]:,}} записей<br>%{{x:.1f}}%<extra></extra>',showlegend=False),row=i,col=1)
        fig.update_xaxes(range=[0,100],ticksuffix='%',showticklabels=i==len(labels),showgrid=False,row=i,col=1)
        fig.update_yaxes(showticklabels=False,showgrid=False,row=i,col=1)
    fig.update_annotations(font=dict(color=MUTED,size=12),xanchor='left',x=0)
    return polish(fig,max(275, 76*len(labels)+60),barmode='stack',bargap=.2,uniformtext_minsize=9,uniformtext_mode='hide')


def attack_pie(df):
    counts=df['attack_type'].value_counts()
    fig=go.Figure(go.Pie(labels=counts.index,values=counts.values,hole=.43,sort=False,
        marker=dict(colors=PALETTE,line=dict(color=PANEL,width=1.5)),textinfo='percent',
        hovertemplate='%{label}<br>%{value:,} записей (%{percent})<extra></extra>'))
    fig.add_annotation(text=f'{len(df):,}'.replace(',',' '),x=.5,y=.5,font=dict(size=21,color=TEXT),showarrow=False)
    return polish(fig,430,legend=dict(orientation='h',y=-.12,x=0,font=dict(size=10)))


def top(df, field):
    # Пара «вендор / продукт» исключает объединение одноимённых продуктов разных поставщиков.
    if field=='product':
        series = df['vendor'].str.cat(df['product'],sep=' / ')
    else:
        series = df[field]
    counts = series.value_counts().head(10).sort_values()
    fig=go.Figure(go.Bar(x=counts.values,y=counts.index,orientation='h',
        marker=dict(color=[GREEN if n==counts.max() else '#277F6C' for n in counts]),
        text=counts.values,textposition='outside',cliponaxis=False,
        hovertemplate='%{y}<br>%{x:,} записей<extra></extra>'))
    fig.update_xaxes(range=[0,max(counts)*1.17],title='Число уязвимостей')
    fig.update_yaxes(automargin=True,showgrid=False)
    return polish(fig,390)


def country_counts(df):
    counts=df['attacker_country'].value_counts().rename_axis('country').reset_index(name='incidents')
    counts['iso3']=counts['country'].map(COUNTRIES)
    return counts


@lru_cache(maxsize=1)
def geography():
    with (Path(__file__).resolve().parent / 'assets' / 'world.geojson').open(encoding='utf-8') as f:
        return json.load(f)


def world_map(df):
    geo = geography()
    counts = country_counts(df).dropna(subset=['iso3']).set_index('iso3')
    features = [f['properties'] for f in geo['features']]
    ids = [f['iso_a3'] for f in features]
    values = [int(counts.loc[code,'incidents']) if code in counts.index else 0 for code in ids]
    names = [str(counts.loc[code,'country']) if code in counts.index else f['name'] for code,f in zip(ids,features)]
    fig=go.Figure(go.Choropleth(geojson=geo,featureidkey='properties.iso_a3',locations=ids,z=values,
        text=names,colorscale=[[0,'#273632'],[.001,'#24534A'],[.35,'#227E68'],[1,GREEN]],zmin=0,zmax=max(max(values),1),
        marker=dict(line=dict(color='#41544E',width=.6),opacity=1),colorbar=dict(title='Записи',thickness=13),
        hovertemplate='%{text}<br>%{z:,} записей в выборке<extra></extra>'))
    # Локальный GeoJSON и пустая подложка MapLibre: нет необходимости в сетевых тайлах.
    fig.update_geos(
        projection_type='natural earth',
        projection_scale=1,
        fitbounds=False,
        showframe=False,
        showcoastlines=False,
        showcountries=False,
        showland=False,
        showocean=False,
        bgcolor=PANEL,
        lataxis_range=[-60, 90],
        lonaxis_range=[-180, 180]
    )

    return polish(fig, 450)


def bubble_data(df):
    return df.groupby(['attack_type','target_sector'],as_index=False).size().rename(columns={'size':'incidents'})


def bubble_heatmap(df):
    counts=bubble_data(df)
    fig=px.scatter(counts,x='target_sector',y='attack_type',size='incidents',color='incidents',
        size_max=30,color_continuous_scale=[[0,'#2B6256'],[.45,'#28A885'],[.83,GREEN],[1,ORANGE]],
        labels={'target_sector':'Отрасль','attack_type':'Тип атаки','incidents':'Записи'},
        category_orders={'target_sector':sorted(counts.target_sector.unique()),'attack_type':sorted(counts.attack_type.unique(),reverse=True)})
    fig.update_traces(marker=dict(line=dict(width=.5,color='#52746B'),opacity=.9),
        hovertemplate='%{y}<br>%{x}<br>%{marker.color:,} записей<extra></extra>')
    fig.update_xaxes(tickangle=-35,showgrid=True,side='bottom')
    fig.update_yaxes(showgrid=True,automargin=True)
    return polish(fig,max(430,30*counts.attack_type.nunique()+100),coloraxis_colorbar=dict(title='Записи',thickness=13))
