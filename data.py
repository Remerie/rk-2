from pathlib import Path
import pandas as pd

DATA_DIR = Path(__file__).resolve().parent / 'cve_datasets'
YEARS = tuple(range(2014, 2027))
COLUMNS = ['cve_id','date','attack_type','vendor','product','cvss_score','severity',
           'attack_vector','access_complexity','privileges_required','user_interaction',
           'confidentiality_impact','integrity_impact','availability_impact',
           'attacker_country','target_sector','affected_hosts','status','exploit_available']
FILTER_FIELDS = ('attack_type','severity','attack_vector','target_sector','attacker_country','status','vendor','product')


def load_datasets(directory=DATA_DIR):
    frames, issues = [], []
    for year in YEARS:
        path = Path(directory) / f'cyberattacks_cve_{year}.csv'
        if not path.is_file():
            issues.append(f'{year}: файл отсутствует.')
            continue
        try:
            # None — реальное значение метрик CVSS, а не пропуск.
            df = pd.read_csv(path, keep_default_na=False)
            missing = set(COLUMNS) - set(df.columns)
            if missing:
                raise ValueError('нет полей: ' + ', '.join(sorted(missing)))
            df = df[COLUMNS].copy()
            df['date'] = pd.to_datetime(df['date'], format='%Y-%m-%d', errors='coerce')
            df['cvss_score'] = pd.to_numeric(df['cvss_score'], errors='coerce')
            df['affected_hosts'] = pd.to_numeric(df['affected_hosts'], errors='coerce')
            valid = (df['date'].dt.year.eq(year) & df['cvss_score'].between(0,10)
                     & df['affected_hosts'].ge(0) & df['affected_hosts'].lt(2**63) & df['affected_hosts'].mod(1).eq(0)
                     & df['cve_id'].astype(str).str.strip().ne(''))
            if (~valid).any():
                issues.append(f'{year}: исключено некорректных строк — {int((~valid).sum())}.')
            df = df.loc[valid].copy()
            df['affected_hosts'] = df['affected_hosts'].astype('int64')
            for col in set(COLUMNS) - {'date','cvss_score','affected_hosts'}:
                df[col] = df[col].astype(str).str.strip().replace('', 'Unknown')
            df['year'] = year
            frames.append(df)
        except (OSError, ValueError, UnicodeError, pd.errors.ParserError) as exc:
            issues.append(f'{year}: {exc}')
    if not frames:
        return pd.DataFrame(columns=COLUMNS + ['year']), issues
    result = pd.concat(frames, ignore_index=True)
    return result, issues


def defaults(years=YEARS):
    years = sorted(set(int(y) for y in years))
    return {'years': years, 'cvss': (0.0,10.0), 'exploit_only': False,
            **{field: [] for field in FILTER_FIELDS}}


def apply_filters(df, filters):
    result = df.loc[df['year'].isin(filters['years'])]
    result = result.loc[result['cvss_score'].between(*filters['cvss'])]
    for field in FILTER_FIELDS:
        if filters.get(field):
            result = result.loc[result[field].isin(filters[field])]
    if filters.get('exploit_only'):
        result = result.loc[result['exploit_available'].eq('Yes')]
    return result


def kpis(df):
    return {'incidents': len(df), 'mean_cvss': float(df['cvss_score'].mean()) if len(df) else None,
            'critical': int(df['severity'].eq('Critical').sum()),
            'hosts': int(df['affected_hosts'].sum()),
            'exploited': int(df['status'].isin(['Exploited','Actively Exploited']).sum()),
            'exploit_available': int(df['exploit_available'].eq('Yes').sum())}


def export_csv(df):
    return df[COLUMNS].to_csv(index=False, date_format='%Y-%m-%d').encode('utf-8-sig')
