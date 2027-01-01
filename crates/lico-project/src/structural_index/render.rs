use super::WorkspaceStructuralFacts;

pub(super) fn estimated_tokens(text: &str) -> usize {
    let words = text
        .split(|c: char| c.is_whitespace() || c.is_ascii_punctuation())
        .filter(|s| !s.is_empty())
        .count();
    let punctuation = text.bytes().filter(u8::is_ascii_punctuation).count();
    text.len().div_ceil(4).max(words + punctuation)
}

fn compact(text: &str, bytes: usize) -> String {
    let end = text.floor_char_boundary(bytes);
    let mut value = text
        .get(..end)
        .unwrap_or(text)
        .replace(['\n', '\r', '\t'], " ")
        .replace("<lico-state-card>", "&lt;lico-state-card&gt;")
        .replace("</lico-state-card>", "&lt;/lico-state-card&gt;");
    if end < text.len() {
        value.push('…');
    }
    value
}

struct Section<'a> {
    label: &'static str,
    items: Box<dyn ExactSizeIterator<Item = String> + 'a>,
    shown: Vec<String>,
}

impl<'a> Section<'a> {
    fn new(label: &'static str, items: impl ExactSizeIterator<Item = String> + 'a) -> Self {
        Self {
            label,
            items: Box::new(items),
            shown: Vec::new(),
        }
    }

    fn line(&self, extra: Option<&str>) -> String {
        let mut line = format!("\n{}: ", self.label);
        line.push_str(&self.shown.join(", "));
        if let Some(next) = extra {
            if !self.shown.is_empty() {
                line.push_str(", ");
            }
            line.push_str(next);
        }
        if self.items.len() != 0 {
            if !self.shown.is_empty() || extra.is_some() {
                line.push(' ');
            }
            line.push_str(&format!("+{} more", self.items.len()));
        }
        line
    }
}

pub(super) fn block(facts: &WorkspaceStructuralFacts, max_tokens: usize) -> Option<String> {
    let schema = &facts.database_schema;
    let mut sections = [
        Section::new(
            "Packages",
            facts.packages.iter().map(|p| {
                let mut item = format!("{} ({})", compact(&p.name, 80), compact(&p.rel_path, 112));
                if !p.description.is_empty() {
                    item.push_str(&format!(" — {}", compact(&p.description, 96)));
                }
                item
            }),
        ),
        Section::new(
            "Interfaces",
            facts.public_interfaces.iter().map(|i| {
                format!(
                    "{} ({})",
                    compact(&i.signature, 128),
                    compact(&i.rel_path, 112)
                )
            }),
        ),
        Section::new("Tables", schema.tables.iter().map(|s| compact(s, 96))),
        Section::new(
            "Tools",
            facts.registered_tools.iter().map(|s| compact(s, 128)),
        ),
    ];
    let mut output = String::from("[Workspace structure]");
    if let Some(n) = schema.highest_migration_number {
        output.push_str(&format!("\nHighest migration: {n}"));
    }
    let mut remaining = sections.iter().filter(|s| s.items.len() != 0).count();
    if remaining == 0 && schema.highest_migration_number.is_none() {
        return None;
    }
    for section in &mut sections {
        if section.items.len() == 0 {
            continue;
        }
        let tokens = max_tokens.saturating_sub(estimated_tokens(&output)) / remaining;
        let bytes = 3200usize.saturating_sub(output.len()) / remaining;
        remaining -= 1;
        let mut line = section.line(None);
        while let Some(next) = section.items.next() {
            let candidate = section.line(Some(&next));
            if candidate.len() > bytes || estimated_tokens(&candidate) > tokens {
                break;
            }
            section.shown.push(next);
            line = candidate;
        }
        if line.len() <= bytes && estimated_tokens(&line) <= tokens {
            output.push_str(&line);
        }
    }
    (output.contains('\n') && super::within_card_budget(&output, max_tokens)).then_some(output)
}
