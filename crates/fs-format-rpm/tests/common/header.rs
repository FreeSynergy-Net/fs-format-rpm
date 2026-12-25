//! The headers of the test packages: tags in, bytes out.

use super::framed;

/// One tag of a header to build.
pub enum Tag<'a> {
    Text(u32, &'a str),
    Texts(u32, &'a [&'a str]),
    Numbers(u32, &'a [u32]),
    Numbers16(u32, &'a [u32]),
    Strings(u32, &'a [String]),
    Wide(u32, &'a [u64]),
    Binary(u32, &'a [u8]),
}

impl Tag<'_> {
    /// A copy of the tag (the tag borrows its values).
    pub fn copy(&self) -> Tag<'_> {
        match self {
            Tag::Text(id, v) => Tag::Text(*id, v),
            Tag::Texts(id, v) => Tag::Texts(*id, v),
            Tag::Numbers(id, v) => Tag::Numbers(*id, v),
            Tag::Numbers16(id, v) => Tag::Numbers16(*id, v),
            Tag::Strings(id, v) => Tag::Strings(*id, v),
            Tag::Wide(id, v) => Tag::Wide(*id, v),
            Tag::Binary(id, v) => Tag::Binary(*id, v),
        }
    }
}

/// A header (or signature header) of the given tags: magic, counts, index, data (numbers aligned to 4 bytes).
pub fn header(tags: &[Tag]) -> Vec<u8> {
    let (mut index, mut data) = (Vec::new(), Vec::new());
    for tag in tags {
        let (id, kind, count) = match tag {
            Tag::Text(id, text) => {
                let at = data.len();
                data.extend(text.as_bytes());
                data.push(0);
                index.extend(entry(*id, 6, at, 1));
                continue;
            }
            Tag::Texts(id, texts) => {
                let at = data.len();
                for text in *texts {
                    data.extend(text.as_bytes());
                    data.push(0);
                }
                index.extend(entry(*id, 8, at, texts.len()));
                continue;
            }
            Tag::Strings(id, texts) => {
                let at = data.len();
                for text in *texts {
                    data.extend(text.as_bytes());
                    data.push(0);
                }
                index.extend(entry(*id, 8, at, texts.len()));
                continue;
            }
            Tag::Numbers16(id, numbers) => {
                data.resize(data.len().next_multiple_of(2), 0);
                let at = data.len();
                for number in *numbers {
                    data.extend(u16::try_from(*number).unwrap().to_be_bytes());
                }
                index.extend(entry(*id, 3, at, numbers.len()));
                continue;
            }
            Tag::Wide(id, numbers) => {
                data.resize(data.len().next_multiple_of(8), 0);
                let at = data.len();
                for number in *numbers {
                    data.extend(number.to_be_bytes());
                }
                index.extend(entry(*id, 5, at, numbers.len()));
                continue;
            }
            Tag::Numbers(id, numbers) => {
                data.resize(data.len().next_multiple_of(4), 0);
                let at = data.len();
                for number in *numbers {
                    data.extend(number.to_be_bytes());
                }
                index.extend(entry(*id, 4, at, numbers.len()));
                continue;
            }
            Tag::Binary(id, bytes) => (*id, 7, bytes.len()),
        };
        let at = data.len();
        if let Tag::Binary(_, bytes) = tag {
            data.extend(*bytes);
        }
        index.extend(entry(id, kind, at, count));
    }
    framed(word(tags.len()), word(data.len()), &index, &data)
}

/// A length or offset as the 32-bit number of the format.
pub fn word(n: usize) -> u32 {
    u32::try_from(n).expect("the fixture is small")
}

fn entry(tag: u32, kind: u32, at: usize, count: usize) -> Vec<u8> {
    [tag, kind, word(at), word(count)]
        .iter()
        .flat_map(|n| n.to_be_bytes())
        .collect()
}
