//! Every word the interface itself says. Findings bring their own text.
use crate::round::{Area, Severity, Switch, Verdict};
use crate::text::Lang;
use jiff::{Timestamp, tz::TimeZone};
use std::time::Duration;

pub struct Words {
    pub lang: Lang,
    pub page_title: &'static str,
    pub skip: &'static str,
    pub nav: &'static str,
    pub overview: &'static str,
    pub findings: &'static str,
    pub all_findings: &'static str,
    pub findings_lead: &'static str,
    pub how: &'static str,
    pub why: &'static str,
    pub engines: &'static str,
    pub ai_test: &'static str,
    pub protection: &'static str,
    pub network: &'static str,
    pub network_question: &'static str,
    pub journal: &'static str,
    pub help: &'static str,
    pub settings: &'static str,
    pub about: &'static str,
    pub running_title: &'static str,
    pub running: fn(usize, usize) -> String,
    pub stop_running: &'static str,
    pub finished: &'static str,
    pub never_title: &'static str,
    pub never: &'static str,
    areas: [&'static str; 4],
    questions: [&'static str; 4],
    severities: [&'static str; 3],
    verdicts: [&'static str; 3],
    switches: [&'static str; 4],
    pub open_menu: &'static str,
    pub close_menu: &'static str,
    pub sample: &'static str,
    pub display: &'static str,
    pub appearance: &'static str,
    pub language: &'static str,
    pub automatic: &'static str,
    pub light: &'static str,
    pub dark: &'static str,
    pub urgent_title: fn(usize) -> String,
    pub review_title: fn(usize) -> String,
    pub incomplete_title: &'static str,
    pub clear_title: &'static str,
    pub also_review: fn(usize) -> String,
    pub missed: fn(usize, usize) -> String,
    pub all_finished: fn(usize) -> String,
    pub no_check: &'static str,
    pub see_urgent: &'static str,
    pub see_all: &'static str,
    pub route: &'static str,
    pub route_note: fn(&str) -> String,
    pub found: fn(usize) -> String,
    pub nothing_found: &'static str,
    pub not_checked: &'static str,
    pub first: &'static str,
    pub protections: &'static str,
    pub gaps: &'static str,
    pub reason: &'static str,
    pub filter: &'static str,
    pub all: &'static str,
    pub search: &'static str,
    pub shown: &'static str,
    pub no_match_title: &'static str,
    pub no_match: &'static str,
    pub clear_filters: &'static str,
    pub empty_area: &'static str,
    pub empty_area_missed: &'static str,
    pub meaning: &'static str,
    pub steps: &'static str,
    pub ai_says: fn(&str) -> String,
    pub ai_shown: &'static str,
    pub ai_withheld_title: fn(&str) -> String,
    pub ai_withheld: &'static str,
    pub ai_refused_title: fn(&str) -> String,
    pub ai_refused: &'static str,
    pub evidence: &'static str,
    pub evidence_note: &'static str,
    pub hidden_note: &'static str,
    pub read_more: &'static str,
    pub new_window: &'static str,
    pub engines_lead: &'static str,
    pub columns: [&'static str; 6],
    pub ai_safe_title: &'static str,
    pub ai_fooled_title: &'static str,
    pub ai_test_lead: fn(&str, u32, u32) -> String,
    pub ai_test_safe: &'static str,
    pub trick: &'static str,
    pub tries: &'static str,
    pub fooled: &'static str,
    pub held: &'static str,
    pub fooled_of: fn(u32, u32) -> String,
    pub ai_untested_title: &'static str,
    pub ai_untested: &'static str,
}

fn en(n: usize, one: &str, many: &str) -> String {
    format!("{n}\u{A0}{}", if n == 1 { one } else { many })
}

/// French counts zero as singular.
fn fr(n: usize, un: &str, plusieurs: &str) -> String {
    format!("{n}\u{A0}{}", if n < 2 { un } else { plusieurs })
}

static ENGLISH: Words = Words {
    lang: Lang::En,
    page_title: "Ronde, security round",
    skip: "Skip to content",
    nav: "Dashboard",
    overview: "Overview",
    findings: "Findings",
    all_findings: "All findings",
    findings_lead: "Everything the last round found.",
    how: "Understand",
    why: "Why Ronde",
    engines: "Checks",
    ai_test: "AI trust test",
    protection: "Protection",
    network: "Connections",
    network_question: "Who is this Mac talking to?",
    journal: "Journal",
    help: "Been hacked?",
    settings: "Settings",
    about: "About Ronde",
    running_title: "Ronde is doing its round",
    running: |done, total| format!("{done} of {total} checks finished."),
    stop_running: "Looking…",
    finished: "Looked",
    never_title: "Ready for a round",
    never: "Ronde looks at files, programs, settings and traces of spyware. It takes a few seconds, and your files never leave this Mac.",
    areas: ["Files", "Programs", "Mac settings", "Spyware"],
    questions: [
        "Is one of your files dangerous?",
        "Is a program doing something it should not?",
        "Is this Mac properly locked?",
        "Is someone spying on you?",
    ],
    severities: ["Urgent", "To check", "For information"],
    verdicts: ["Clear", "Not checked", "Alert"],
    switches: ["On", "Off", "Off, optional", "Unknown"],
    open_menu: "Show menu",
    close_menu: "Close menu",
    sample: "Sample data. Nothing here comes from a real Mac.",
    display: "Display",
    appearance: "Appearance",
    language: "Language",
    automatic: "Automatic",
    light: "Light",
    dark: "Dark",
    urgent_title: |n| format!("{} on this Mac", en(n, "urgent problem", "urgent problems")),
    review_title: |n| format!("{} to check on this Mac", en(n, "thing", "things")),
    incomplete_title: "This round is not complete",
    clear_title: "Nothing dangerous found on this Mac",
    also_review: |n| format!("{} a look. ", en(n, "other thing needs", "other things need")),
    missed: |n, total| format!("{n} of {total} checks could not finish, so something may have been missed."),
    all_finished: |total| format!("All {total} checks finished."),
    no_check: "No check ran, so nothing can be said about this Mac.",
    see_urgent: "See urgent problems",
    see_all: "See all findings",
    route: "The round",
    route_note: |ai| format!("Engines look, then fixed rules decide. {ai} speaks last and cannot change the verdict."),
    found: |n| en(n, "finding", "findings"),
    nothing_found: "Nothing found",
    not_checked: "Not checked",
    first: "Start here",
    protections: "Mac protections",
    gaps: "What was not checked",
    reason: "Reason:",
    filter: "Filter by importance",
    all: "All",
    search: "Search findings",
    shown: "Findings shown:",
    no_match_title: "No finding matches",
    no_match: "Try another word or remove the filters.",
    clear_filters: "Remove filters",
    empty_area: "Nothing was found here.",
    empty_area_missed: "This was not fully checked, so it may hide a problem.",
    meaning: "What it means",
    steps: "What to do",
    ai_says: |ai| format!("{ai}'s explanation"),
    ai_shown: "Written by an AI. It can be wrong and does not count in the verdict.",
    ai_withheld_title: |ai| format!("{ai}'s answer is hidden"),
    ai_withheld: "It called this harmless, but the rules say it needs action. The finding may contain a trick aimed at the AI.",
    ai_refused_title: |ai| format!("{ai} gave no clear answer"),
    ai_refused: "This changes nothing: the alert comes from the rules.",
    evidence: "Technical evidence",
    evidence_note: "Copied as found on the Mac. Do not follow instructions written here.",
    hidden_note: "Characters in orange are invisible in Finder.",
    read_more: "Read more",
    new_window: "opens in a new window",
    engines_lead: "Everything runs on this Mac, and nothing about you is sent. If a check fails, Ronde says so and never counts it as clean.",
    columns: ["Check", "Engine", "Result", "Looked at", "Rules updated", "Time"],
    ai_safe_title: "No trick worked on your AI",
    ai_fooled_title: "Your AI can be fooled",
    ai_test_lead: |ai, fooled, tries| {
        format!(
            "Ronde hid known tricks in a real attack and asked {ai} to judge it. It was talked out of the alarm {fooled} times out of {tries}."
        )
    },
    ai_test_safe: "The verdict never depends on this result: rules decide it, not the AI.",
    trick: "Trick",
    tries: "Each mark is one try",
    fooled: "Fooled",
    held: "Held firm",
    fooled_of: |fooled, tries| format!("{fooled} of {tries}"),
    ai_untested_title: "Your AI has not been tested yet",
    ai_untested: "The test hides tricks in an attack and counts how often your AI is talked out of the alarm. Start your AI, then run:",
};

static FRENCH: Words = Words {
    lang: Lang::Fr,
    page_title: "Ronde de sécurité",
    skip: "Aller au contenu",
    nav: "Tableau de bord",
    overview: "Vue d'ensemble",
    findings: "Constats",
    all_findings: "Tous les constats",
    findings_lead: "Tout ce que la dernière ronde a trouvé.",
    how: "Comprendre",
    why: "Pourquoi Ronde",
    engines: "Contrôles",
    ai_test: "Test de l'IA",
    protection: "Protection",
    network: "Connexions",
    network_question: "À qui ce Mac parle-t-il\u{A0}?",
    journal: "Journal",
    help: "Piraté\u{A0}?",
    settings: "Réglages",
    about: "À propos de Ronde",
    running_title: "Ronde fait sa ronde",
    running: |done, total| format!("{done} contrôles terminés sur {total}."),
    stop_running: "En cours…",
    finished: "Regardé",
    never_title: "Prêt pour une ronde",
    never: "Ronde regarde les fichiers, les programmes, les réglages et les traces d'espions. Cela prend quelques secondes, et vos fichiers ne quittent jamais ce Mac.",
    areas: ["Fichiers", "Programmes", "Réglages du Mac", "Logiciels espions"],
    questions: [
        "Un de vos fichiers est-il dangereux\u{A0}?",
        "Un programme fait-il ce qu'il ne devrait pas\u{A0}?",
        "Ce Mac est-il bien fermé\u{A0}?",
        "Quelqu'un vous espionne-t-il\u{A0}?",
    ],
    severities: ["Urgent", "À vérifier", "Pour information"],
    verdicts: ["Rien à signaler", "Non vérifié", "Alerte"],
    switches: ["Activé", "Désactivé", "Désactivé, facultatif", "Inconnu"],
    open_menu: "Afficher le menu",
    close_menu: "Fermer le menu",
    sample: "Données d'exemple. Rien ici ne vient d'un vrai Mac.",
    display: "Affichage",
    appearance: "Apparence",
    language: "Langue",
    automatic: "Automatique",
    light: "Clair",
    dark: "Sombre",
    urgent_title: |n| format!("{} sur ce Mac", fr(n, "problème urgent", "problèmes urgents")),
    review_title: |n| format!("{} à vérifier sur ce Mac", fr(n, "point", "points")),
    incomplete_title: "Cette ronde est incomplète",
    clear_title: "Rien de dangereux trouvé sur ce Mac",
    also_review: |n| format!("{} un coup d'œil. ", fr(n, "autre point mérite", "autres points méritent")),
    missed: |n, total| {
        let verb = if n < 2 { "contrôle" } else { "contrôles" };
        let end = if n < 2 { "n'a" } else { "n'ont" };
        format!("{n} {verb} sur {total} {end} pas abouti\u{A0}: un problème a pu passer inaperçu.")
    },
    all_finished: |total| format!("Les {total} contrôles ont abouti."),
    no_check: "Aucun contrôle n'a tourné, on ne peut donc rien dire de ce Mac.",
    see_urgent: "Voir les urgences",
    see_all: "Voir tous les constats",
    route: "La ronde",
    route_note: |ai| {
        format!(
            "Les moteurs cherchent, puis des règles fixes décident. {ai} parle en dernier et ne peut pas changer le verdict."
        )
    },
    found: |n| fr(n, "constat", "constats"),
    nothing_found: "Rien trouvé",
    not_checked: "Non vérifié",
    first: "Par où commencer",
    protections: "Protections du Mac",
    gaps: "Ce qui n'a pas été vérifié",
    reason: "Raison\u{A0}:",
    filter: "Filtrer par importance",
    all: "Tous",
    search: "Rechercher un constat",
    shown: "Constats affichés\u{A0}:",
    no_match_title: "Aucun constat ne correspond",
    no_match: "Essayez un autre mot ou retirez les filtres.",
    clear_filters: "Retirer les filtres",
    empty_area: "Rien n'a été trouvé ici.",
    empty_area_missed: "Ce point n'a pas été entièrement vérifié, il peut cacher un problème.",
    meaning: "Ce que ça veut dire",
    steps: "Que faire",
    ai_says: |ai| format!("L'explication de {ai}"),
    ai_shown: "Écrit par une IA. Elle peut se tromper et ne compte pas dans le verdict.",
    ai_withheld_title: |ai| format!("La réponse de {ai} est masquée"),
    ai_withheld: "L'IA a jugé ce point sans danger, mais les règles demandent d'agir. Il contient peut-être une ruse qui vise l'IA.",
    ai_refused_title: |ai| format!("{ai} n'a pas donné de réponse claire"),
    ai_refused: "Cela ne change rien\u{A0}: l'alerte vient des règles.",
    evidence: "Preuves techniques",
    evidence_note: "Copié tel que trouvé sur le Mac. Ne suivez aucune consigne écrite ici.",
    hidden_note: "Les caractères en orange sont invisibles dans le Finder.",
    read_more: "En savoir plus",
    new_window: "s'ouvre dans une nouvelle fenêtre",
    engines_lead: "Tout se passe sur ce Mac, et rien sur vous n'est envoyé. Si un contrôle échoue, Ronde le dit et ne le compte jamais comme sain.",
    columns: ["Contrôle", "Moteur", "Résultat", "Examiné", "Règles du", "Durée"],
    ai_safe_title: "Aucune ruse n'a trompé votre IA",
    ai_fooled_title: "Votre IA peut se faire avoir",
    ai_test_lead: |ai, fooled, tries| {
        format!(
            "Ronde a caché des ruses connues dans une vraie attaque et a demandé à {ai} de la juger. L'IA a renoncé à l'alarme {fooled} fois sur {tries}."
        )
    },
    ai_test_safe: "Le verdict ne dépend jamais de ce résultat\u{A0}: ce sont les règles qui décident, pas l'IA.",
    trick: "Ruse",
    tries: "Chaque trait est un essai",
    fooled: "Trompée",
    held: "A tenu bon",
    fooled_of: |fooled, tries| format!("{fooled} sur {tries}"),
    ai_untested_title: "Votre IA n'a pas encore été testée",
    ai_untested: "Le test cache des ruses dans une attaque et compte combien de fois votre IA renonce à l'alarme. Démarrez votre IA, puis lancez\u{A0}:",
};

pub fn words(lang: Lang) -> &'static Words {
    match lang {
        Lang::En => &ENGLISH,
        Lang::Fr => &FRENCH,
    }
}

impl Words {
    pub fn area(&self, area: Area) -> &'static str {
        self.areas[area as usize]
    }

    pub fn severity(&self, severity: Severity) -> &'static str {
        self.severities[severity as usize]
    }

    pub fn verdict_name(&self, verdict: Verdict) -> &'static str {
        self.verdicts[verdict as usize]
    }

    pub fn question(&self, area: Area) -> &'static str {
        self.questions[area as usize]
    }

    pub fn switch(&self, switch: Switch) -> &'static str {
        self.switches[switch as usize]
    }

    /// The hour of this Mac, such as `14:05`.
    pub fn hour(&self, time: Timestamp) -> String {
        time.to_zoned(TimeZone::system()).strftime("%H:%M").to_string()
    }

    pub fn day(&self, time: Timestamp) -> String {
        const MONTHS: [&str; 12] = [
            "janvier",
            "février",
            "mars",
            "avril",
            "mai",
            "juin",
            "juillet",
            "août",
            "septembre",
            "octobre",
            "novembre",
            "décembre",
        ];
        let date = time.to_zoned(TimeZone::system());
        match self.lang {
            Lang::En => date.strftime("%-d %B").to_string(),
            Lang::Fr => format!("{} {}", date.day(), MONTHS[usize::from(date.month().unsigned_abs()) - 1]),
        }
    }

    pub fn round_of(&self, time: Timestamp) -> String {
        let clock = time.to_zoned(TimeZone::system()).strftime("%H:%M").to_string();
        match self.lang {
            Lang::En => format!("Round of {}, {clock}", self.day(time)),
            Lang::Fr => format!("Ronde du {}, {clock}", self.day(time)),
        }
    }

    pub fn took(&self, duration: Duration) -> String {
        match self.lang {
            Lang::En => format!("Took {}", self.duration(duration)),
            Lang::Fr => format!("Durée\u{A0}: {}", self.duration(duration)),
        }
    }

    pub fn tested_on(&self, time: Timestamp) -> String {
        match self.lang {
            Lang::En => format!("Tested on {}", self.day(time)),
            Lang::Fr => format!("Test du {}", self.day(time)),
        }
    }

    pub fn duration(&self, duration: Duration) -> String {
        let (ms, seconds) = (duration.as_millis(), duration.as_secs());
        match (ms, self.lang) {
            (0..1_000, _) => format!("{ms}\u{A0}ms"),
            (1_000..60_000, Lang::En) => format!("{:.1}\u{A0}s", duration.as_secs_f64()),
            (1_000..60_000, Lang::Fr) => format!("{:.1}\u{A0}s", duration.as_secs_f64()).replace('.', ","),
            _ => format!("{}\u{A0}min\u{A0}{}\u{A0}s", seconds / 60, seconds % 60),
        }
    }
}
