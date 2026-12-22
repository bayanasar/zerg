// SPDX-License-Identifier: BSD-3-Clause
//! Reading files, well-meant and hostile, by the program itself.

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use flate2::write::ZlibEncoder;
use flate2::Compression;
use zerg_search::extract::{Extract, Extractor, Kind, Limits, Problem};
use zerg_search::passage::Block;
use zip::write::SimpleFileOptions;

const TIME: Duration = Duration::from_secs(20);
const MEMORY: u64 = 1 << 30;

async fn read_within(
    kind: Kind,
    bytes: &[u8],
    time: Duration,
    memory: u64,
) -> Result<Extract, Problem> {
    let program = PathBuf::from(env!("CARGO_BIN_EXE_zerg-search"));
    with(program, kind, bytes, time, memory).await
}

async fn with(
    program: PathBuf,
    kind: Kind,
    bytes: &[u8],
    time: Duration,
    memory: u64,
) -> Result<Extract, Problem> {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    Extractor::new(program, Limits { time, memory }, 1)
        .read(kind, file)
        .await
        .unwrap()
}

async fn read(kind: Kind, bytes: &[u8]) -> Result<Extract, Problem> {
    read_within(kind, bytes, TIME, MEMORY).await
}

fn script(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/files")
        .join(name)
}

fn text(extract: &Extract) -> String {
    let blocks = extract.blocks.iter().map(|block| match block {
        Block::Heading { level, text } => format!("{} {text}", "#".repeat(usize::from(*level))),
        Block::Text(text) => text.clone(),
        Block::Table(rows) => rows.join("\n"),
        Block::Page(n) => format!("[{n}]"),
    });
    blocks.collect::<Vec<_>>().join("\n")
}

fn package(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in parts {
        zip.start_file(*name, SimpleFileOptions::default()).unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

const RELATIONS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const OFFICE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const TYPES: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const WORD: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const SHEET: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";

fn relations(list: &[(&str, &str, &str)]) -> String {
    let list: String = list
        .iter()
        .map(|(id, kind, target)| {
            format!(r#"<Relationship Id="{id}" Type="{OFFICE}/{kind}" Target="{target}"/>"#)
        })
        .collect();
    format!(r#"<?xml version="1.0"?><Relationships xmlns="{RELATIONS}">{list}</Relationships>"#)
}

fn types(list: &[(&str, &str)]) -> String {
    let list: String = list
        .iter()
        .map(|(part, kind)| {
            let kind = format!("application/vnd.openxmlformats-officedocument.{kind}+xml");
            format!(r#"<Override PartName="{part}" ContentType="{kind}"/>"#)
        })
        .collect();
    format!(
        r#"<?xml version="1.0"?><Types xmlns="{TYPES}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>{list}</Types>"#
    )
}

/// A Word document with this in its body.
fn word(body: &str) -> Vec<u8> {
    let types = types(&[("/word/document.xml", "wordprocessingml.document.main")]);
    let relations = relations(&[("rId1", "officeDocument", "word/document.xml")]);
    let document = format!(
        r#"<?xml version="1.0"?><w:document xmlns:w="{WORD}"><w:body>{body}</w:body></w:document>"#
    );
    package(&[
        ("[Content_Types].xml", types.as_bytes()),
        ("_rels/.rels", relations.as_bytes()),
        ("word/document.xml", document.as_bytes()),
    ])
}

fn paragraph(text: &str) -> String {
    format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>")
}

/// A PDF of one page that draws with this, the page's resources being these.
fn pdf(resources: &str, more: &[Vec<u8>], content: &[u8], filter: &str) -> Vec<u8> {
    let mut objects: Vec<Vec<u8>> = vec![
        b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec(),
        format!("<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents 4 0 R/Resources<<{resources}>>>>")
            .into_bytes(),
        [
            format!("<</Length {}{filter}>>stream\n", content.len()).as_bytes(),
            content,
            b"\nendstream",
        ]
        .concat(),
    ];
    objects.extend_from_slice(more);
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut places = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        places.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend(object);
        out.extend(b"\nendobj\n");
    }
    let start = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for place in places {
        out.extend(format!("{place:010} 00000 n \n").as_bytes());
    }
    out.extend(
        format!(
            "trailer<</Size {}/Root 1 0 R>>\nstartxref\n{start}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// A PDF that names a Chinese font without holding it, as older programs do.
fn chinese_pdf(lines: &[&str]) -> Vec<u8> {
    let mut content = String::from("BT /F1 12 Tf 60 780 Td 16 TL\n");
    for line in lines {
        let hex: String = line
            .encode_utf16()
            .map(|unit| format!("{unit:04X}"))
            .collect();
        content += &format!("<{hex}> Tj T*\n");
    }
    content += "ET";
    let font = b"<</Type/Font/Subtype/Type0/BaseFont/MSung-Light/Encoding/UniCNS-UCS2-H/DescendantFonts[6 0 R]>>";
    let inner = b"<</Type/Font/Subtype/CIDFontType0/BaseFont/MSung-Light/CIDSystemInfo<</Registry(Adobe)/Ordering(CNS1)/Supplement 0>>/DW 1000>>";
    pdf(
        "/Font<</F1 5 0 R>>",
        &[font.to_vec(), inner.to_vec()],
        content.as_bytes(),
        "",
    )
}

fn zeros_deflated(mebibytes: usize, byte: u8) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    let some = vec![byte; 1 << 20];
    for _ in 0..mebibytes {
        encoder.write_all(&some).unwrap();
    }
    encoder.finish().unwrap()
}

#[tokio::test]
async fn word_documents() {
    let body = format!(
        r#"<w:p><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:r><w:t>第三章 差旅報銷</w:t></w:r></w:p>{}<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden</w:t></w:r><w:del><w:r><w:delText>deleted</w:delText></w:r></w:del><w:r><w:t>shown</w:t></w:r></w:p><w:tbl><w:tr><w:tc>{}</w:tc><w:tc>{}</w:tc></w:tr></w:tbl>"#,
        paragraph("員工出差的住宿費每晚上限為八百元。"),
        paragraph("經理"),
        paragraph("1200"),
    );
    let extract = read(Kind::Docx, &word(&body)).await.unwrap();
    let text = text(&extract);
    assert!(text.contains("第三章 差旅報銷"), "{text}");
    assert!(
        text.contains("員工出差的住宿費每晚上限為八百元。"),
        "{text}"
    );
    assert!(
        text.contains("經理 | 1200") && text.contains("shown"),
        "{text}"
    );
    assert!(
        !text.contains("hidden") && !text.contains("deleted"),
        "{text}"
    );
    assert!(!extract.cut);
}

#[tokio::test]
async fn spreadsheets() {
    let types = types(&[
        ("/xl/workbook.xml", "spreadsheetml.sheet.main"),
        ("/xl/worksheets/sheet1.xml", "spreadsheetml.worksheet"),
        ("/xl/worksheets/sheet2.xml", "spreadsheetml.worksheet"),
    ]);
    let top = relations(&[("rId1", "officeDocument", "xl/workbook.xml")]);
    let inner = relations(&[
        ("rId1", "worksheet", "worksheets/sheet1.xml"),
        ("rId2", "worksheet", "worksheets/sheet2.xml"),
    ]);
    let workbook = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{SHEET}" xmlns:r="{OFFICE}"><sheets><sheet name="預算" sheetId="1" r:id="rId1"/><sheet name="Hidden" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>"#
    );
    let sheet = |cells: &str| {
        format!(
            r#"<?xml version="1.0"?><worksheet xmlns="{SHEET}"><sheetData>{cells}</sheetData></worksheet>"#
        )
    };
    let one = sheet(
        r#"<row r="1"><c r="A1" t="inlineStr"><is><t>部門</t></is></c><c r="B1" t="inlineStr"><is><t>金額</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>財務部</t></is></c><c r="B2"><v>120000</v></c></row>"#,
    );
    let two = sheet(r#"<row r="1"><c r="A1" t="inlineStr"><is><t>salaries</t></is></c></row>"#);
    let file = package(&[
        ("[Content_Types].xml", types.as_bytes()),
        ("_rels/.rels", top.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", inner.as_bytes()),
        ("xl/worksheets/sheet1.xml", one.as_bytes()),
        ("xl/worksheets/sheet2.xml", two.as_bytes()),
    ]);
    let text = text(&read(Kind::Xlsx, &file).await.unwrap());
    assert_eq!(text, "# 預算\n部門 | 金額\n財務部 | 120000");
}

#[tokio::test]
async fn pdfs() {
    let lines = ["第三章 差旅報銷", "Hotels cost 800 a night at most."];
    let extract = read(Kind::Pdf, &chinese_pdf(&lines)).await.unwrap();
    let text = text(&extract);
    assert!(text.starts_with("[1]\n"), "{text}");
    for line in lines {
        assert!(text.contains(line), "{text}");
    }
    // A page without any text is not a mistake.
    let empty = read(Kind::Pdf, &pdf("", &[], b"10 10 50 50 re f", ""))
        .await
        .unwrap();
    assert_eq!(empty, Extract::default());
}

/// With a font of its own, of which it holds only the characters it uses, as
/// browsers and word processors write them.
#[tokio::test]
async fn pdfs_with_their_own_fonts() {
    let file = std::fs::read(script("own-font.pdf")).unwrap();
    let text = text(&read(Kind::Pdf, &file).await.unwrap());
    assert!(
        text.contains("員工出差的住宿費每晚上限為八百元，超過部分須經部門主管審批後方可報銷。"),
        "{text}"
    );
    assert!(text.contains("Kubernetes 叢集 v1.35"), "{text}");
}

/// Anyone may open it, and only changing it takes a password.
#[tokio::test]
async fn pdfs_locked_against_changes() {
    let file = std::fs::read(script("locked.pdf")).unwrap();
    let text = text(&read(Kind::Pdf, &file).await.unwrap());
    assert!(text.contains("Hotels cost 800 a night at most."), "{text}");
}

#[tokio::test]
async fn files_behind_a_password() {
    let file = std::fs::read(script("password.pdf")).unwrap();
    assert_eq!(read(Kind::Pdf, &file).await, Err(Problem::Password));
    // What an Office file becomes: a compound file with the real one inside.
    let mut file = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec();
    file.resize(1024, 0);
    file.extend("EncryptedPackage".encode_utf16().flat_map(u16::to_le_bytes));
    file.resize(4096, 0);
    assert_eq!(read(Kind::Docx, &file).await, Err(Problem::Password));
}

/// Files made to exhaust whoever reads them. Each ends within its time and
/// memory, with an error or with what there was to read.
#[tokio::test]
async fn hostile_files_end_in_time() {
    let flat = "a".repeat(64 << 20);
    let nested = |open: &str, close: &str, deep: usize| {
        format!(
            "{}{}{}",
            open.repeat(deep),
            paragraph("x"),
            close.repeat(deep)
        )
    };
    let (table, end) = ("<w:tbl><w:tr><w:tc>", "</w:tc></w:tr></w:tbl>");
    let many: Vec<String> = (0..70_000).map(|i| format!("word/{i}.xml")).collect();
    let many: Vec<(&str, &[u8])> = many.iter().map(|name| (name.as_str(), &b"x"[..])).collect();
    let entities = r#"<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;"><!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;"><!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;"><!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;"><!ENTITY g "&f;&f;&f;&f;&f;&f;&f;&f;"><!ENTITY h "&g;&g;&g;&g;&g;&g;&g;&g;">]><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>&h;</w:t></w:r></w:p></w:body></w:document>"#;
    let entities = package(&[
        (
            "[Content_Types].xml",
            types(&[("/word/document.xml", "wordprocessingml.document.main")]).as_bytes(),
        ),
        (
            "_rels/.rels",
            relations(&[("rId1", "officeDocument", "word/document.xml")]).as_bytes(),
        ),
        ("word/document.xml", entities.as_bytes()),
    ]);
    let flate = "/Filter/FlateDecode";
    let twice = {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&zeros_deflated(512, b' ')).unwrap();
        encoder.finish().unwrap()
    };
    let cycle = pdf("", &[], b"", "");
    let cycle = String::from_utf8_lossy(&cycle)
        .replace("/Kids[3 0 R]", "/Kids[2 0 R]")
        .into_bytes();
    let drawing = b"BT /F1 12 Tf (x) Tj ET ".repeat(2 << 20);
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&drawing).unwrap();
    let drawing = encoder.finish().unwrap();
    let font = b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>".to_vec();
    let itself = b"<</Type/XObject/Subtype/Form/BBox[0 0 9 9]/Resources<</XObject<</X 5 0 R>>>>/Length 16>>stream\n/X Do /X Do /X Do\nendstream".to_vec();
    let samples: Vec<(&str, Kind, Vec<u8>)> = vec![
        (
            "a Word document that inflates to 64 MiB",
            Kind::Docx,
            word(&paragraph(&flat)),
        ),
        (
            "tables in tables, 100,000 deep",
            Kind::Docx,
            word(&nested(table, end, 100_000)),
        ),
        ("a package of 70,000 parts", Kind::Docx, package(&many)),
        ("entities that multiply", Kind::Docx, entities),
        (
            "a PDF page that inflates to 512 MiB",
            Kind::Pdf,
            pdf("", &[], &zeros_deflated(512, b' '), flate),
        ),
        (
            "a PDF page packed twice",
            Kind::Pdf,
            pdf("", &[], &twice, "/Filter[/FlateDecode/FlateDecode]"),
        ),
        ("a PDF whose pages hold themselves", Kind::Pdf, cycle),
        (
            "a PDF with a drawing in itself",
            Kind::Pdf,
            pdf("/XObject<</X 5 0 R>>", &[itself], b"/X Do", ""),
        ),
        (
            "a PDF of two million words on a page",
            Kind::Pdf,
            pdf("/Font<</F1 5 0 R>>", &[font], &drawing, flate),
        ),
        (
            "arrays in arrays",
            Kind::Pdf,
            pdf(&format!("/A {}", "[".repeat(1 << 20)), &[], b"", ""),
        ),
        (
            "a million open elements",
            Kind::Html,
            "<div><table><tr><td>".repeat(1 << 18).into_bytes(),
        ),
        (
            "one element of 32 MiB",
            Kind::Html,
            format!("<p {}", "a='b' ".repeat(6 << 20)).into_bytes(),
        ),
        ("64 MiB on a line", Kind::Text, flat.clone().into_bytes()),
        (
            "30 million lines",
            Kind::Csv,
            "a\n".repeat(30 << 20).into_bytes(),
        ),
    ];
    // Half of what the largest would take, so that they need not be larger.
    let (little, memory) = (Duration::from_secs(5), 256 << 20);
    for (what, kind, bytes) in &samples {
        let begun = Instant::now();
        let answer = read_within(*kind, bytes, little, memory).await;
        let took = begun.elapsed();
        let said = match &answer {
            Ok(extract) => format!("{} blocks, cut: {}", extract.blocks.len(), extract.cut),
            Err(problem) => format!("{problem:?}"),
        };
        println!("{what}: {} KiB, {took:.1?}, {said}", bytes.len() >> 10);
        assert!(took < little * 3, "{what}: {took:?}");
        let text = answer.map_or(0, |extract| text(&extract).len());
        assert!(text <= 9 << 20, "{what}: {text} bytes of text");
    }
}

/// Bytes that are not what the name says, for every kind.
#[tokio::test]
async fn damaged_files_are_errors() {
    let word = word(&paragraph(&"員工出差。".repeat(500)));
    let pdf = chinese_pdf(&["第三章 差旅報銷"; 30]);
    let mut dice = 0x2026_1222_u64;
    let noise: Vec<u8> = (0..200_000)
        .map(|_| {
            dice ^= dice << 13;
            dice ^= dice >> 7;
            dice ^= dice << 17;
            dice as u8
        })
        .collect();
    let kinds = [
        Kind::Docx,
        Kind::Xlsx,
        Kind::Pptx,
        Kind::Doc,
        Kind::Xls,
        Kind::Ppt,
        Kind::Pdf,
    ];
    for kind in kinds {
        for (what, bytes) in [
            ("nothing", &[][..]),
            ("noise", &noise),
            ("half a Word document", &word[..word.len() / 2]),
            ("half a PDF", &pdf[..pdf.len() / 2]),
            ("text", "這不是文件".as_bytes()),
        ] {
            // Half a PDF may still have a page to read.
            match read(kind, bytes).await {
                Err(Problem::Unreadable) => {}
                Ok(extract) if kind == Kind::Pdf => {
                    println!("{kind:?} {what}: {}", text(&extract));
                }
                other => panic!("{kind:?} {what}: {other:?}"),
            }
        }
    }
    // Text is read whatever it is.
    for kind in [Kind::Html, Kind::Markdown, Kind::Csv, Kind::Text] {
        for bytes in [&noise[..], &[], &word] {
            read(kind, bytes).await.unwrap();
        }
    }
}

#[tokio::test]
async fn memory_is_limited() {
    // It holds the file itself first.
    let file = b"a\n\n".repeat(20 << 20);
    let (time, little) = (TIME, 48 << 20);
    assert_eq!(
        read_within(Kind::Text, &file, time, little).await,
        Err(Problem::Failed)
    );
    let small = read_within(Kind::Text, b"a", time, little).await.unwrap();
    assert_eq!(small.blocks, [Block::Text("a".into())]);
}

#[tokio::test]
async fn time_is_limited() {
    let begun = Instant::now();
    let second = Duration::from_secs(1);
    let answer = with(script("hangs.sh"), Kind::Text, b"", second, MEMORY).await;
    assert_eq!(answer, Err(Problem::TooSlow));
    assert!(begun.elapsed() < 10 * second);
    // And one that writes more than it ever should.
    let answer = with(script("floods.sh"), Kind::Text, b"", TIME, MEMORY).await;
    assert_eq!(answer, Err(Problem::Failed));
}

#[tokio::test]
async fn the_reader_is_told_nothing() {
    let answer = with(script("looks-around.sh"), Kind::Pdf, b"", TIME, MEMORY)
        .await
        .unwrap();
    let told = format!("/|none|extract --kind pdf --seconds 20 --memory {MEMORY}");
    assert_eq!(answer.title, Some(told));
}
