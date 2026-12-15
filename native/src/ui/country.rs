//! Определение страны сервера по названию профиля (без GeoIP-базы).
//! Подписки и профили обычно содержат страну/город в имени — этого достаточно для
//! человекочитаемой подписи на главном экране.

const COUNTRIES: &[(&[&str], &str)] = &[
    (&["финлянд", "finland", "helsinki", "хельсинки"], "Финляндия"),
    (&["герман", "germany", "deutschland", "frankfurt", "франкфурт", "berlin", "берлин"], "Германия"),
    (&["нидерланд", "netherlands", "holland", "amsterdam", "амстердам"], "Нидерланды"),
    (&["сша", "usa", "united states", "america", "new york", "нью-йорк", "dallas", "даллас", "seattle", "сиэтл"], "США"),
    (&["великобритани", "uk", "united kingdom", "london", "лондон", "britain"], "Великобритания"),
    (&["франци", "france", "paris", "париж"], "Франция"),
    (&["швеци", "sweden", "stockholm", "стокгольм"], "Швеция"),
    (&["швейцари", "switzerland", "zurich", "цюрих"], "Швейцария"),
    (&["турци", "turkey", "türkiye", "istanbul", "стамбул"], "Турция"),
    (&["казахстан", "kazakhstan", "алматы", "almaty"], "Казахстан"),
    (&["польш", "poland", "warsaw", "варшава"], "Польша"),
    (&["латви", "latvia", "riga", "рига"], "Латвия"),
    (&["литв", "lithuania", "vilnius", "вильнюс"], "Литва"),
    (&["эстони", "estonia", "tallinn", "таллин"], "Эстония"),
    (&["австри", "austria", "vienna", "вена"], "Австрия"),
    (&["чехи", "czech", "prague", "прага"], "Чехия"),
    (&["испани", "spain", "madrid", "мадрид"], "Испания"),
    (&["итали", "italy", "rome", "рим", "milan", "милан"], "Италия"),
    (&["канад", "canada", "toronto", "торонто", "montreal", "монреаль"], "Канада"),
    (&["япони", "japan", "tokyo", "токио"], "Япония"),
    (&["сингапур", "singapore"], "Сингапур"),
    (&["гонконг", "hong kong", "hongkong"], "Гонконг"),
    (&["оаэ", "uae", "emirates", "dubai", "дубай"], "ОАЭ"),
    (&["инди", "india", "mumbai", "мумбаи"], "Индия"),
    (&["австрали", "australia", "sydney", "сидней"], "Австралия"),
    (&["бразили", "brazil", "sao paulo", "сан-паулу"], "Бразилия"),
    (&["норвеги", "norway", "oslo", "осло"], "Норвегия"),
    (&["дания", "denmark", "copenhagen", "копенгаген"], "Дания"),
    (&["чехия", "czechia"], "Чехия"),
    (&["серби", "serbia", "belgrade", "белград"], "Сербия"),
    (&["армян", "armenia", "yerevan", "ереван"], "Армения"),
    (&["грузи", "georgia", "tbilisi", "тбилиси"], "Грузия"),
    (&["молдов", "moldova", "chisinau", "кишинёв", "кишинев"], "Молдова"),
    (&["румын", "romania", "bucharest", "бухарест"], "Румыния"),
    (&["болгари", "bulgaria", "sofia", "софия"], "Болгария"),
    (&["венгри", "hungary", "budapest", "будапешт"], "Венгрия"),
    (&["израил", "israel", "tel aviv", "тель-авив"], "Израиль"),
    (&["корея", "korea", "seoul", "сеул"], "Южная Корея"),
    (&["китай", "china", "hongkong", "hong kong"], "Китай"),
    (&["мексик", "mexico"], "Мексика"),
    (&["аргентин", "argentina"], "Аргентина"),
    (&["юар", "south africa"], "ЮАР"),
];

/// Вернуть русское название страны, если оно угадывается по имени профиля/сервера.
pub fn guess(name: &str, server: &str) -> Option<&'static str> {
    let hay = format!("{} {}", name, server).to_lowercase();
    // Сначала ищем более длинные/специфичные совпадения: "Южная Корея" не должна
    // превращаться в "Корея" из-за порядка списка, а "Китай" — перехватывать Гонконг.
    let mut best: Option<(&'static str, usize)> = None;
    for (needles, label) in COUNTRIES {
        for needle in *needles {
            if hay.contains(needle) {
                let score = needle.chars().count();
                if best.map(|(_, b)| score > b).unwrap_or(true) {
                    best = Some((label, score));
                }
            }
        }
    }
    best.map(|(label, _)| label)
}

/// Русское название по ISO-коду страны из геолокации.
pub fn name_for_code(code: &str) -> Option<&'static str> {
    Some(match code.trim().to_ascii_uppercase().as_str() {
        "RU" => "Россия",
        "DE" => "Германия",
        "NL" => "Нидерланды",
        "US" => "США",
        "GB" => "Великобритания",
        "FR" => "Франция",
        "SE" => "Швеция",
        "CH" => "Швейцария",
        "TR" => "Турция",
        "KZ" => "Казахстан",
        "PL" => "Польша",
        "LV" => "Латвия",
        "LT" => "Литва",
        "EE" => "Эстония",
        "AT" => "Австрия",
        "CZ" => "Чехия",
        "ES" => "Испания",
        "IT" => "Италия",
        "CA" => "Канада",
        "JP" => "Япония",
        "SG" => "Сингапур",
        "HK" => "Гонконг",
        "AE" => "ОАЭ",
        "IN" => "Индия",
        "AU" => "Австралия",
        "BR" => "Бразилия",
        "NO" => "Норвегия",
        "DK" => "Дания",
        "RS" => "Сербия",
        "AM" => "Армения",
        "GE" => "Грузия",
        "MD" => "Молдова",
        "RO" => "Румыния",
        "BG" => "Болгария",
        "HU" => "Венгрия",
        "IL" => "Израиль",
        "KR" => "Южная Корея",
        "CN" => "Китай",
        "MX" => "Мексика",
        "AR" => "Аргентина",
        "ZA" => "ЮАР",
        "FI" => "Финляндия",
        "UA" => "Украина",
        "BY" => "Беларусь",
        "PT" => "Португалия",
        "IE" => "Ирландия",
        "BE" => "Бельгия",
        "LU" => "Люксембург",
        "IS" => "Исландия",
        "SK" => "Словакия",
        "SI" => "Словения",
        "HR" => "Хорватия",
        "GR" => "Греция",
        "CY" => "Кипр",
        "MT" => "Мальта",
        "AL" => "Албания",
        "BA" => "Босния и Герцеговина",
        "MK" => "Северная Македония",
        "ME" => "Черногория",
        _ => return None,
    })
}

/// Региональные индикаторы (эмодзи-флаг) из двухбуквенного кода страны.
pub fn flag_for_code(code: &str) -> Option<String> {
    let code = code.trim().to_ascii_uppercase();
    if code.len() != 2 || !code.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let flag: Option<String> = code
        .chars()
        .map(|c| char::from_u32(0x1F1E6 + (c as u32 - 'A' as u32)))
        .collect();
    flag
}

fn with_flag(code: Option<&str>, label: String) -> String {
    match code.and_then(flag_for_code) {
        Some(flag) => format!("{flag} {label}"),
        None => label,
    }
}

/// Страна фактического выхода (после каскадов). Показывается только по
/// данным, полученным через сам VPN; без них возвращает None.
pub fn exit_display(code: Option<&str>, country: Option<&str>) -> Option<String> {
    if let Some(label) = code.and_then(name_for_code) {
        return Some(with_flag(code, label.to_string()));
    }
    country
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|c| with_flag(code, c.to_string()))
}

/// Страна сервера (для подписи «сервер: …», пока выход ещё не определён).
pub fn server_display(
    name: &str,
    server: &str,
    country_code: Option<&str>,
    country: Option<&str>,
) -> Option<String> {
    if let Some(label) = country_code.and_then(name_for_code) {
        return Some(with_flag(country_code, label.to_string()));
    }
    if let Some(country) = country.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(with_flag(country_code, country.to_string()));
    }
    guess(name, server).map(str::to_string)
}
