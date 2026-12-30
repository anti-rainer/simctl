//! SIM home-country lookup and the country/MCC table used by proxy rules.
//!
//! The table is compiled in, so proxy routing never depends on a data file or
//! on an Internet request from the UI. Values mirror celmux's
//! `celmux-carrier` country table (musalbas/mcc-mnc-table, MIT).

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MccCountry {
    pub mcc: &'static str,
    pub iso: &'static str,
}

const MCC_ISO: &str = concat!(
    "202GR204NL206BE208FR212MC213AD214ES216HU218BA219HR220RS221XK222IT225VA226RO228CH230CZ231SK232AT234GB235GB238DK240SE242NO244FI246LT247LV248EE250RU255UA257BY259MD260PL262DE266GI268PT270LU272IE274IS276AL278MT280CY282GE283AM284BG286TR288FO289GE290GL292SM293SI294MK295LI297ME",
    "302CA308PM310US311US312US313US314US315US316US330PR334MX338JM340GP342BB344AG346KY348VG350BM352GD354MS356KN358LC360VC362CW363AW364BS365AI366DM368CU370DO372HT374TT376TC",
    "400AZ401KZ402BT404IN405IN410PK412AF413LK414MM415LB416JO417SY418IQ419KW420SA421YE422OM424AE425IL426BH427QA428MN429NP430AE431AE432IR434UZ436TJ437KG438TM440JP441JP450KR452VN454HK455MO456KH457LA460CN461CN466TW467KP470BD472MV",
    "502MY505AU510ID514TL515PH520TH525SG528BN530NZ537PG539TO540SB541VU542FJ543WF544AS545KI546NC547PF548CK549WS550FM551MH552PW553TV555NU",
    "602EG603DZ604MA605TN606LY607GM608SN609MR610ML611GN612CI613BF614NE615TG616BJ617MU618LR619SL620GH621NG622TD623CF624CM625CV626ST627GQ628GA629CG630CD631AO632GW633SC634SD635RW636ET637SO638DJ639KE640TZ641UG642BI643MZ645ZM646MG647YT648ZW649NA650MW651LS652BW653SZ654KM655ZA657ER658SH659SS",
    "702BZ704GT706SV708HN710NI712CR714PA716PE722AR724BR730CL732CO734VE736BO738GY740EC744PY746SR748UY750FK",
);

pub const MCC_COUNTRY_COUNT: usize = MCC_ISO.len() / 5;

#[allow(dead_code)]
pub fn country_for_mcc(mcc: &str) -> Option<MccCountry> {
    let mcc = mcc.trim();
    if mcc.len() != 3 || !mcc.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes = MCC_ISO.as_bytes();
    let mut low = 0usize;
    let mut high = MCC_COUNTRY_COUNT;
    while low < high {
        let middle = low + (high - low) / 2;
        match bytes[middle * 5..middle * 5 + 3].cmp(mcc.as_bytes()) {
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle,
            std::cmp::Ordering::Equal => {
                low = middle;
                high = middle;
            }
        }
    }
    if low == MCC_COUNTRY_COUNT || &bytes[low * 5..low * 5 + 3] != mcc.as_bytes() {
        return None;
    }
    let start = low * 5;
    Some(MccCountry {
        mcc: &MCC_ISO[start..start + 3],
        iso: &MCC_ISO[start + 3..start + 5],
    })
}

pub fn countries() -> impl ExactSizeIterator<Item = MccCountry> {
    (0..MCC_COUNTRY_COUNT).map(|index| {
        let start = index * 5;
        MccCountry {
            mcc: &MCC_ISO[start..start + 3],
            iso: &MCC_ISO[start + 3..start + 5],
        }
    })
}

pub fn country_display_name(iso: &str) -> &str {
    match iso {
        "CN" => "中国",
        "HK" => "中国香港",
        "MO" => "中国澳门",
        "TW" => "中国台湾",
        "JP" => "日本",
        "KR" => "韩国",
        "SG" => "新加坡",
        "MY" => "马来西亚",
        "TH" => "泰国",
        "AU" => "澳大利亚",
        "US" => "美国",
        "CA" => "加拿大",
        "GB" => "英国",
        "DE" => "德国",
        "FR" => "法国",
        _ => iso,
    }
}

/// Country groups with sorted MCC lists, ordered by ISO code.
pub fn country_table() -> Vec<(&'static str, &'static str, Vec<String>)> {
    let mut grouped: std::collections::BTreeMap<&'static str, Vec<String>> =
        std::collections::BTreeMap::new();
    for country in countries() {
        grouped
            .entry(country.iso)
            .or_default()
            .push(country.mcc.to_owned());
    }
    grouped
        .into_iter()
        .map(|(iso, mut mccs)| {
            mccs.sort();
            (iso, country_display_name(iso), mccs)
        })
        .collect()
}
