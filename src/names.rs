//! Location names: transliteration, English names, lookup by query.

use crate::state::Server;

const TRANSLIT: &[(char, &str)] = &[
    ('а', "a"), ('б', "b"), ('в', "v"), ('г', "g"), ('д', "d"), ('е', "e"), ('ё', "e"), ('ж', "zh"),
    ('з', "z"), ('и', "i"), ('й', "j"), ('к', "k"), ('л', "l"), ('м', "m"), ('н', "n"), ('о', "o"),
    ('п', "p"), ('р', "r"), ('с', "s"), ('т', "t"), ('у', "u"), ('ф', "f"), ('х', "h"), ('ц', "c"),
    ('ч', "ch"), ('ш', "sh"), ('щ', "sch"), ('ъ', ""), ('ы', "y"), ('ь', ""), ('э', "e"), ('ю', "ju"),
    ('я', "ja"),
];

/// Russian names from the subscription -> English.
const RU_EN: &[(&str, &str)] = &[
    // countries
    ("нидерланды", "Netherlands"), ("оаэ", "UAE"), ("греция", "Greece"), ("австрия", "Austria"),
    ("болгария", "Bulgaria"), ("колумбия", "Colombia"), ("бельгия", "Belgium"), ("румыния", "Romania"),
    ("франция", "France"), ("чехия", "Czechia"), ("германия", "Germany"), ("дания", "Denmark"),
    ("аргентина", "Argentina"), ("финляндия", "Finland"), ("гонконг", "Hong Kong"), ("хорватия", "Croatia"),
    ("венгрия", "Hungary"), ("ирландия", "Ireland"), ("турция", "Turkey"), ("юар", "South Africa"),
    ("япония", "Japan"), ("южная корея", "South Korea"), ("казахстан", "Kazakhstan"), ("перу", "Peru"),
    ("литва", "Lithuania"), ("испания", "Spain"), ("италия", "Italy"), ("малайзия", "Malaysia"), ("сша", "USA"),
    ("норвегия", "Norway"), ("польша", "Poland"), ("португалия", "Portugal"), ("мексика", "Mexico"),
    ("бразилия", "Brazil"), ("швеция", "Sweden"), ("сингапур", "Singapore"), ("россия", "Russia"),
    ("словакия", "Slovakia"), ("австралия", "Australia"), ("израиль", "Israel"), ("украина", "Ukraine"),
    ("великобритания", "UK"), ("канада", "Canada"), ("швейцария", "Switzerland"), ("нигерия", "Nigeria"),
    ("латвия", "Latvia"), ("эстония", "Estonia"), ("сербия", "Serbia"), ("молдова", "Moldova"),
    ("грузия", "Georgia"), ("армения", "Armenia"), ("индия", "India"), ("китай", "China"), ("тайвань", "Taiwan"),
    // cities
    ("амстердам", "Amsterdam"), ("фуджейра", "Fujairah"), ("афины", "Athens"), ("вена", "Vienna"),
    ("софия", "Sofia"), ("богота", "Bogota"), ("брюссель", "Brussels"), ("бухарест", "Bucharest"),
    ("париж", "Paris"), ("прага", "Prague"), ("франкфурт-на-майне", "Frankfurt"), ("берлин", "Berlin"),
    ("копенгаген", "Copenhagen"), ("буэнос-айрес", "Buenos Aires"), ("оулу", "Oulu"), ("загреб", "Zagreb"),
    ("будапешт", "Budapest"), ("дублин", "Dublin"), ("стамбул", "Istanbul"), ("йоханнесбург", "Johannesburg"),
    ("токио", "Tokyo"), ("сеул", "Seoul"), ("алматы", "Almaty"), ("лима", "Lima"), ("вильнюс", "Vilnius"),
    ("мадрид", "Madrid"), ("милан", "Milan"), ("куала-лумпур", "Kuala Lumpur"), ("нью-йорк", "New York"),
    ("осло", "Oslo"), ("варшава", "Warsaw"), ("лиссабон", "Lisbon"), ("керетаро", "Queretaro"),
    ("сан-паулу", "Sao Paulo"), ("стокгольм", "Stockholm"), ("москва", "Moscow"), ("братислава", "Bratislava"),
    ("сидней", "Sydney"), ("тель-авив", "Tel Aviv"), ("киев", "Kyiv"), ("лондон", "London"),
    ("лос-анджелес", "Los Angeles"), ("хьюстон", "Houston"), ("майами", "Miami"), ("сан-хосе", "San Jose"),
    ("торонто", "Toronto"), ("цюрих", "Zurich"), ("лагос", "Lagos"), ("хельсинки", "Helsinki"),
    ("рига", "Riga"), ("таллин", "Tallinn"), ("белград", "Belgrade"), ("тбилиси", "Tbilisi"), ("ереван", "Yerevan"),
    ("кишинев", "Chisinau"), ("дубай", "Dubai"), ("рим", "Rome"), ("мюнхен", "Munich"),
];

/// Other things one may type in a query.
const ALIASES: &[(&str, &str)] = &[
    ("us", "usa"), ("america", "usa"), ("gb", "uk"), ("britain", "uk"), ("england", "uk"),
    ("holland", "netherlands"), ("emirates", "uae"), ("czech", "czechia"), ("korea", "south korea"),
    ("nyc", "new york"), ("la", "los angeles"), ("kiev", "kyiv"), ("frankfurt am main", "frankfurt"),
];

fn is_flag_char(c: char) -> bool {
    (0x1F1E6..=0x1F1FF).contains(&(c as u32))
}

fn latin(text: &str) -> String {
    let mut out = String::new();
    for c in text.to_lowercase().chars() {
        match TRANSLIT.iter().find(|(ru, _)| *ru == c) {
            Some((_, lat)) => out.push_str(lat),
            None if c == '_' => {}
            None => out.push(c),
        }
    }
    out
}

/// "new york" -> "New York".
fn title(text: &str) -> String {
    let mut out = String::new();
    let mut inside_word = false;
    for c in text.chars() {
        if c.is_alphabetic() {
            if inside_word {
                out.extend(c.to_lowercase());
            } else {
                out.extend(c.to_uppercase());
            }
            inside_word = true;
        } else {
            out.push(c);
            inside_word = false;
        }
    }
    out
}

/// "🇩🇪 Франкфурт-на-Майне, Германия, Extra" -> "🇩🇪 Frankfurt, Germany, Extra".
pub fn en(name: &str) -> String {
    if name.is_empty() {
        return "?".to_string();
    }
    let flag: String = name.chars().filter(|c| is_flag_char(*c)).collect();
    let rest: String = name.chars().filter(|c| !is_flag_char(*c)).collect();
    let parts: Vec<String> = rest
        .trim()
        .split(',')
        .map(|p| {
            let p = p.trim();
            let key = p.to_lowercase();
            match RU_EN.iter().find(|(ru, _)| *ru == key) {
                Some((_, english)) => english.to_string(),
                None => title(&latin(p)),
            }
        })
        .collect();
    let prefix = if flag.is_empty() { String::new() } else { format!("{flag} ") };
    prefix + &parts.join(", ")
}

pub fn en_opt(name: Option<&str>) -> String {
    en(name.unwrap_or(""))
}

/// "🇩🇪 Frankfurt, Germany, Extra" -> "🇩🇪 Frankfurt".
pub fn short(name: &str) -> String {
    en(name).split(',').next().unwrap_or("").to_string()
}

/// 🇩🇪 -> "de".
pub fn flag_code(name: &str) -> String {
    name.chars()
        .filter(|c| is_flag_char(*c))
        .filter_map(|c| char::from_u32(c as u32 - 0x1F1E6 + 'a' as u32))
        .take(2)
        .collect()
}

/// Everything after the flag: "🇩🇪 frankfurt, germany" -> "frankfurt, germany".
pub fn after_flag(name: &str) -> &str {
    name.split_once(' ').map_or(name, |(_, rest)| rest)
}

fn matching(a: &[char], b: &[char]) -> usize {
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    // longest common block; ties go to the earliest one in `a`, then in `b`
    let (mut start_a, mut start_b, mut best) = (0, 0, 0);
    let mut prev = vec![0usize; b.len() + 1];
    for i in 0..a.len() {
        let mut cur = vec![0usize; b.len() + 1];
        for j in 0..b.len() {
            if a[i] == b[j] {
                let len = prev[j] + 1;
                cur[j + 1] = len;
                if len > best {
                    best = len;
                    start_a = i + 1 - len;
                    start_b = j + 1 - len;
                }
            }
        }
        prev = cur;
    }
    if best == 0 {
        return 0;
    }
    best + matching(&a[..start_a], &b[..start_b]) + matching(&a[start_a + best..], &b[start_b + best..])
}

/// Ratcliff/Obershelp similarity, 0.0..=1.0.
fn ratio(a: &str, b: &str) -> f64 {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    2.0 * matching(&a, &b) as f64 / (a.len() + b.len()) as f64
}

/// All locations matching the query, best first.
pub fn find<'a>(query: &str, servers: &'a [Server]) -> Vec<&'a Server> {
    if !query.is_empty() && query.chars().all(|c| c.is_ascii_digit()) {
        let i: usize = query.parse().unwrap_or(0);
        return if (1..=servers.len()).contains(&i) { vec![&servers[i - 1]] } else { Vec::new() };
    }
    let q = query.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ");
    let q = ALIASES.iter().find(|(alias, _)| *alias == q).map_or(q.clone(), |(_, full)| full.to_string());
    let names: Vec<String> = servers.iter().map(|s| en(&s.name).to_lowercase()).collect();
    let by = |keep: &dyn Fn(&Server, &str) -> bool| -> Vec<&'a Server> {
        servers.iter().zip(&names).filter(|(s, n)| keep(s, n)).map(|(s, _)| s).collect()
    };

    let mut hits = by(&|s, _| flag_code(&s.name) == q);
    if hits.is_empty() {
        hits = by(&|_, n| after_flag(n).split(", ").any(|part| part == q));
    }
    if hits.is_empty() {
        hits = by(&|s, n| n.contains(&q) || s.name.to_lowercase().contains(&q));
    }
    if hits.is_empty() && q.chars().count() >= 4 {
        // typos: pariss, stokholm
        let score = |n: &str| -> f64 {
            let words: Vec<String> = n.replace(',', " ").split_whitespace().map(String::from).collect();
            let pairs: Vec<String> = words.windows(2).map(|w| w.join(" ")).collect();
            words.iter().chain(&pairs).map(|w| ratio(&q, w)).fold(0.0, f64::max)
        };
        let scores: Vec<f64> = names.iter().map(|n| score(n)).collect();
        let best = scores.iter().copied().fold(0.0, f64::max);
        if best >= 0.8 {
            hits = servers.iter().zip(&scores).filter(|(_, sc)| **sc == best).map(|(s, _)| s).collect();
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn servers() -> Vec<Server> {
        ["🇩🇪 Берлин, Германия", "🇩🇪 Франкфурт-на-Майне, Германия, Extra", "🇵🇱 Варшава, Польша", "🇺🇸 Нью-Йорк, США"]
            .iter()
            .map(|n| Server { name: n.to_string(), outbound: json!({}) })
            .collect()
    }

    fn found(query: &str) -> Vec<String> {
        let list = servers();
        find(query, &list).iter().map(|s| short(&s.name)).collect()
    }

    #[test]
    fn english_names() {
        assert_eq!(en("🇩🇪 Франкфурт-на-Майне, Германия, Extra"), "🇩🇪 Frankfurt, Germany, Extra");
        assert_eq!(en("🇷🇺 Нижний Новгород, Россия"), "🇷🇺 Nizhnij Novgorod, Russia");
        assert_eq!(en(""), "?");
        assert_eq!(flag_code("🇩🇪 Берлин"), "de");
    }

    #[test]
    fn lookup() {
        assert_eq!(found("de"), ["🇩🇪 Berlin", "🇩🇪 Frankfurt"]);
        assert_eq!(found("2"), ["🇩🇪 Frankfurt"]);
        assert_eq!(found("poland"), ["🇵🇱 Warsaw"]);
        assert_eq!(found("NYC"), ["🇺🇸 New York"]);
        assert_eq!(found("frank"), ["🇩🇪 Frankfurt"]);
        assert_eq!(found("berlinn"), ["🇩🇪 Berlin"]);
        assert!(found("nowhere").is_empty());
        assert!(found("9").is_empty());
    }

    #[test]
    fn similarity() {
        assert!((ratio("stokholm", "stockholm") - 16.0 / 17.0).abs() < 1e-9);
        assert_eq!(ratio("abc", "xyz"), 0.0);
    }
}
