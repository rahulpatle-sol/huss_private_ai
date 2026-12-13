//! M12: connectors. Statement liberation v0: bank CSV export -> sealed vault records.
//! `Connector` is the provider-agnostic seam; Plaid or a PDF parser plug in behind it later.
use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub struct Txn {
    pub date: String,
    pub description: String,
    pub amount: f64,
}

pub trait Connector {
    fn id(&self) -> &str;
    fn fetch(&self, raw: &str) -> Result<Vec<Txn>>;
}

/// Expects a header row containing date, description (or narration/details) and amount.
pub struct CsvStatement;

impl Connector for CsvStatement {
    fn id(&self) -> &str {
        "csv-statement"
    }
    fn fetch(&self, raw: &str) -> Result<Vec<Txn>> {
        let mut rdr = csv::ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::All)
            .from_reader(raw.as_bytes());
        let headers: Vec<String> = rdr
            .headers()
            .map_err(|e| Error::Input(e.to_string()))?
            .iter()
            .map(str::to_lowercase)
            .collect();
        let col = |names: &[&str]| {
            headers
                .iter()
                .position(|h| names.iter().any(|n| h.contains(n)))
        };
        let (d, t, a) = (
            col(&["date"]),
            col(&["description", "narration", "details", "memo"]),
            col(&["amount"]),
        );
        let (Some(d), Some(t), Some(a)) = (d, t, a) else {
            return Err(Error::Input(
                "CSV needs date, description and amount columns".into(),
            ));
        };
        let mut out = vec![];
        for rec in rdr.records() {
            let rec = rec.map_err(|e| Error::Input(e.to_string()))?;
            let amount = rec
                .get(a)
                .unwrap_or("")
                .replace([',', '₹', '$'], "")
                .parse::<f64>()
                .map_err(|_| Error::Input(format!("bad amount in row {:?}", rec)))?;
            out.push(Txn {
                date: rec.get(d).unwrap_or("").into(),
                description: rec.get(t).unwrap_or("").into(),
                amount,
            });
        }
        Ok(out)
    }
}
