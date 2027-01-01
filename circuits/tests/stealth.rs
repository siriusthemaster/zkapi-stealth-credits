//! ERC-8441 scheme 3 against the 12 erc8441-ts known-answer vectors, recipient view detection,
//! and note recovery from the one-time key.
use credit_stark::note::{self, Note};
use credit_stark::stealth;

struct Ka {
    id: String,
    recipient: String,
    seed: Vec<u8>,
    meta: Vec<u8>,
    spending_key: Vec<u8>,
    esk: [u8; 32],
    m: [u8; 32],
    address: [u8; 20],
    announced: Vec<u8>,
    view_tag: u8,
    stealth_key: [u8; 32],
}

fn h(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn vectors() -> Vec<Ka> {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/erc8441-scheme3-known-answers.json"
    ))
    .unwrap();
    let j: serde_json::Value = serde_json::from_str(&raw).unwrap();
    j["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Ka {
            id: v["id"].as_str().unwrap().into(),
            recipient: v["recipient"].as_str().unwrap().into(),
            seed: h(v, "seed"),
            meta: h(v, "metaAddress"),
            spending_key: h(v, "spendingKey"),
            esk: h(v, "esk").try_into().unwrap(),
            m: h(v, "m").try_into().unwrap(),
            address: h(v, "stealthAddress").try_into().unwrap(),
            announced: h(v, "announcedKey"),
            view_tag: v["viewTag"].as_u64().unwrap() as u8,
            stealth_key: h(v, "stealthKey").try_into().unwrap(),
        })
        .collect()
}

fn keys(v: &Ka) -> stealth::Keys {
    stealth::generate_keys(&v.seed.clone().try_into().unwrap()).unwrap()
}

#[test]
fn known_answers_match_erc8441_ts() {
    let vs = vectors();
    assert_eq!(vs.len(), 12);
    for v in &vs {
        let k = keys(v);
        assert_eq!(k.meta_address, v.meta, "{} meta-address", v.id);
        assert_eq!(
            k.spending_key.to_vec(),
            v.spending_key,
            "{} spending key",
            v.id
        );
        let pay = stealth::pay(&v.meta, &v.esk, &v.m).unwrap();
        assert_eq!(pay.stealth_address, v.address, "{} stealth address", v.id);
        assert_eq!(pay.announced_key, v.announced, "{} announced key", v.id);
        assert_eq!(pay.view_tag, v.view_tag, "{} view tag", v.id);
        let sk = stealth::scan(&k, &v.address, &v.announced, &[v.view_tag, 0xAA]).unwrap();
        assert_eq!(sk, v.stealth_key, "{} stealth key", v.id);
    }
}

#[test]
fn wrong_recipient_does_not_detect() {
    let vs = vectors();
    let mut checked = 0;
    for v in &vs {
        for other in vs.iter().filter(|o| o.recipient != v.recipient) {
            let k = keys(other);
            assert!(
                stealth::scan(&k, &v.address, &v.announced, &[v.view_tag]).is_none(),
                "{} seen by {}",
                v.id,
                other.id
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 76);
}

#[test]
fn wrong_view_tag_or_address_is_skipped() {
    let v = &vectors()[0];
    let k = keys(v);
    assert!(stealth::scan(&k, &v.address, &v.announced, &[v.view_tag.wrapping_add(1)]).is_none());
    let mut addr = v.address;
    addr[19] ^= 1;
    assert!(stealth::scan(&k, &addr, &v.announced, &[v.view_tag]).is_none());
    assert!(stealth::scan(&k, &v.address, &v.announced, &[]).is_none());
    assert!(stealth::scan(&k, &v.address, &v.announced[..100], &[v.view_tag]).is_none());
}

#[test]
fn note_is_recovered_from_seed_by_scanning() {
    let v = &vectors()[3];
    let domain = note::domain_element(31337, &[0x11; 20]);
    let deposited = Note::from_stealth_key(&v.stealth_key, 1000).commitment(domain);
    let sk = stealth::scan(&keys(v), &v.address, &v.announced, &[v.view_tag]).unwrap();
    assert_eq!(
        Note::from_stealth_key(&sk, 1000).commitment(domain),
        deposited
    );
    // a foreign seed recovers nothing
    let other = vectors()
        .into_iter()
        .find(|o| o.recipient != v.recipient)
        .unwrap();
    assert!(stealth::scan(&keys(&other), &v.address, &v.announced, &[v.view_tag]).is_none());
}
