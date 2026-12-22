//! The RDF canonicalisation `ssi` runs before it checks a Data Integrity signature, copied with a
//! work budget, so the gateway can refuse a document whose canonicalisation would take unbounded
//! work before `ssi` starts it.
//!
//! The algorithm is copied from `ssi-rdf` 0.1.1 (`src/urdna2015.rs`, `normalize` and
//! `hash_n_degree_quads`), Copyright Spruce Systems, Inc., licensed under the Apache License,
//! Version 2.0. It keeps that implementation's behaviour, so the work counted here is the work
//! `ssi` would do. The steps whose cost grows only with the size of the document are `ssi-rdf`'s
//! own functions.
//!
//! Changes from the original: each hash is charged the statements and bytes it reads, one step
//! per statement and per [`BYTES_PER_STEP`] bytes, and each n-degree hash one step more. Each
//! list of related blank nodes is charged its number of orderings times its length before any
//! ordering is built, the recursion is limited to [`MAX_RECURSION_DEPTH`], and the work stops with
//! [`BudgetSpent`] once the budget is spent. The orderings are produced in the same order as
//! `combination` 0.1.5, which `ssi-rdf` uses.
//!
//! The statements counted are the ones `ssi` canonicalises, built by `ssi`'s own expansion of the
//! typed document and of each proof's configuration.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result};
use linked_data::LinkedData;
use sha2::{Digest, Sha256};
use ssi::claims::data_integrity::AnyDataIntegrity;
use ssi::json_ld::rdf_types::{BlankId, BlankIdBuf, Quad, Triple};
use ssi::json_ld::{Expandable, JsonLdLoaderProvider, JsonLdNodeObject};
use ssi::rdf::urdna2015::{
    BlankNodeComponents, HashNDegreeQuadsOutput, IdentifierIssuer, NormalizationState, hash_first_degree_quads,
    hash_related_blank_node, issue_identifier,
};
use ssi::rdf::{AnyLdEnvironment, LdEnvironment, LexicalInterpretation, LexicalQuad, LexicalQuadRef, NQuadsStatement};

use super::statement_meter::{self, Measure, Unmeasured};

/// The deepest the n-degree hashing may recurse. Each level is a blank node that canonicalisation
/// could not yet tell apart from another, reached from the one above it.
const MAX_RECURSION_DEPTH: usize = 32;

/// The bytes of N-Quads hashing costs one step for, on top of one step per statement.
const BYTES_PER_STEP: u64 = 64;

/// The prefix of the labels canonicalisation issues.
const CANONICAL_LABEL_PREFIX: &str = "_:c14n";

/// Canonicalisation would take more work than the budget allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("canonicalisation would take more work than the budget allows")]
struct BudgetSpent;

struct Budget<'a> {
    remaining: u64,
    depth: usize,
    first_degree_cost: HashMap<&'a BlankId, u64>,
}

impl Budget<'_> {
    fn spend(
        &mut self,
        steps: u64,
    ) -> Result<(), BudgetSpent> {
        self.remaining = self
            .remaining
            .checked_sub(steps)
            .ok_or(BudgetSpent)?;
        Ok(())
    }
}

/// Whether `quads` name a blank node with the prefix canonicalisation uses for its own labels,
/// which no document needs.
fn names_a_canonical_label(quads: &[LexicalQuad]) -> bool {
    quads.iter().any(|quad| {
        quad.as_lexical_quad_ref()
            .blank_node_components()
            .into_iter()
            .any(|blank_node| {
                blank_node
                    .as_str()
                    .starts_with(CANONICAL_LABEL_PREFIX)
            })
    })
}

/// The steps canonicalising `quads` takes, or [`BudgetSpent`] as soon as it would take more than
/// `budget`.
fn canonicalisation_work(
    quads: &[LexicalQuad],
    budget: u64,
) -> Result<u64, BudgetSpent> {
    canonicalise(quads, budget).map(|(_, spent)| spent)
}

/// The statements `ssi` canonicalises for a document, built by `ssi`'s own expansion: the document
/// without its proofs, and each proof's configuration.
pub(super) struct CanonicalisedGraphs {
    pub(super) claims: Vec<LexicalQuad>,
    pub(super) proofs: Vec<Vec<LexicalQuad>>,
}

/// What canonicalising one presentation and its credentials may take: the steps of the
/// canonicalisation, and the bytes the N-Quads lines of the statements it reads may take, which are
/// measured before any statement is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CanonicalisationBudget {
    pub(super) steps: u64,
    pub(super) statement_bytes: u64,
}

impl std::ops::Sub for CanonicalisationBudget {
    type Output = Self;

    fn sub(
        self,
        spent: Self,
    ) -> Self {
        Self {
            steps: self.steps - spent.steps,
            statement_bytes: self.statement_bytes - spent.statement_bytes,
        }
    }
}

/// The most bytes the N-Quads lines of one proof's configuration may take. A proof the gateway or a
/// trust agent makes takes about 1 KB; `ssi` builds a proof's statements into an indexed dataset,
/// which costs far more per byte than the document's own statements.
const MAX_PROOF_STATEMENT_BYTES: u64 = 16 * 1024;

/// Takes the bytes of the statements `value` turns into, `times` over, from `remaining`, refusing it
/// before any statement is built when they would take more than is left or `limit`.
fn spend_statement_bytes(
    value: &impl LinkedData<LexicalInterpretation, ()>,
    times: u64,
    limit: u64,
    remaining: &mut u64,
    what: &str,
) -> Result<Measure> {
    let measure = statement_meter::measure(value, limit.min(*remaining / times)).map_err(|refusal| match refusal {
        Unmeasured::TooLarge(_) => anyhow::anyhow!("{what} would make more RDF statements than the gateway allows"),
        Unmeasured::TooDeep => anyhow::anyhow!("{what} nests its RDF statements deeper than the gateway allows"),
        Unmeasured::NotAGraph => anyhow::anyhow!("{what} cannot be read as RDF: {refusal}"),
    })?;
    *remaining -= measure.bytes * times;
    Ok(measure)
}

/// Refuses `quads` unless they are the statements `measured` counted, so a statement the
/// measurement missed cannot be canonicalised unbounded.
fn ensure_measured(
    quads: &[LexicalQuad],
    measured: Measure,
    what: &str,
) -> Result<()> {
    let built = Measure {
        statements: quads.len() as u64,
        bytes: quads
            .iter()
            .map(|quad| {
                NQuadsStatement(quad)
                    .to_string()
                    .len() as u64
            })
            .sum(),
    };
    anyhow::ensure!(built == measured, "{what} makes other RDF statements than the gateway measured");
    Ok(())
}

/// The graphs `ssi` canonicalises before it checks `document`'s signatures, expanded with the same
/// functions `ssi` uses, so the work counted is the work `ssi` does on exactly these statements.
/// The statements of each graph are measured against `statement_bytes` before they are built: the
/// document's once for each proof, since `ssi` canonicalises it once for each proof it checks, and
/// each proof's configuration once, within [`MAX_PROOF_STATEMENT_BYTES`].
pub(super) async fn graphs_ssi_canonicalises<T>(
    document: &AnyDataIntegrity<T>,
    environment: &impl JsonLdLoaderProvider,
    what: &str,
    statement_bytes: &mut u64,
) -> Result<CanonicalisedGraphs>
where
    T: JsonLdNodeObject + Expandable,
{
    let mut ld = LdEnvironment::default();
    let expanded = document
        .claims
        .expand_with(&mut ld, environment.loader())
        .await
        .map_err(|e| anyhow::anyhow!("{what} cannot be expanded as JSON-LD: {e}"))?;
    let checks = document.proofs.len().max(1) as u64;
    let measured = spend_statement_bytes(&expanded, checks, u64::MAX, statement_bytes, what)?;
    let claims = ld
        .quads_of(&expanded)
        .map_err(|e| anyhow::anyhow!("{what} cannot be read as RDF: {e}"))?;
    ensure_measured(&claims, measured, what)?;
    let mut proofs = Vec::with_capacity(document.proofs.len());
    for (i, proof) in document
        .proofs
        .iter()
        .enumerate()
    {
        let what = format!("{what} proof {i}");
        let expanded = proof
            .configuration()
            .embed(&document.claims)
            .expand(environment.loader())
            .await
            .map_err(|e| anyhow::anyhow!("{what} cannot be expanded as JSON-LD: {e}"))?;
        spend_statement_bytes(&expanded, 1, MAX_PROOF_STATEMENT_BYTES, statement_bytes, &what)?;
        let configuration = expanded
            .extract(&mut (), &mut LexicalInterpretation::new((), ssi::rdf::generator::Blank::new()))
            .map_err(|e| anyhow::anyhow!("{what} cannot be expanded as JSON-LD: {e}"))?;
        let quads = configuration
            .graph
            .iter()
            .map(|Triple(subject, predicate, object)| {
                Some(
                    Quad(
                        subject
                            .as_lexical_term_ref()
                            .into_id()?,
                        predicate
                            .as_lexical_term_ref()
                            .into_iri()?,
                        object.as_lexical_term_ref(),
                        None,
                    )
                    .into_owned(),
                )
            })
            .collect::<Option<Vec<_>>>()
            .with_context(|| format!("{what} is not a graph of statements"))?;
        proofs.push(quads);
    }
    Ok(CanonicalisedGraphs { claims, proofs })
}

/// Takes the work of canonicalising `document` from `budget`, refusing it when that would spend
/// more than is left, before `ssi` canonicalises it, which it does before checking any signature.
/// `ssi` canonicalises the document without its proofs once for each proof it checks, and each
/// proof's configuration on its own.
pub(super) async fn ensure_canonicalisation_is_bounded<T>(
    document: &AnyDataIntegrity<T>,
    environment: &impl JsonLdLoaderProvider,
    what: &str,
    budget: &mut CanonicalisationBudget,
) -> Result<()>
where
    T: JsonLdNodeObject + Expandable,
{
    let graphs = graphs_ssi_canonicalises(document, environment, what, &mut budget.statement_bytes).await?;
    let checks = graphs.proofs.len().max(1) as u64;
    spend_canonicalisation_work(&graphs.claims, checks, &mut budget.steps, what)?;
    for (i, proof) in graphs
        .proofs
        .iter()
        .enumerate()
    {
        spend_canonicalisation_work(proof, 1, &mut budget.steps, &format!("{what} proof {i}"))?;
    }
    Ok(())
}

/// Takes the work of canonicalising `quads` `times` times from `remaining`, refusing the document
/// once that would spend more than is left, or when it names a blank node like a label
/// canonicalisation issues.
fn spend_canonicalisation_work(
    quads: &[LexicalQuad],
    times: u64,
    remaining: &mut u64,
    what: &str,
) -> Result<()> {
    anyhow::ensure!(!names_a_canonical_label(quads), "{what} names a blank node like a canonical label");
    let spent = canonicalisation_work(quads, *remaining / times)
        .map_err(|_| anyhow::anyhow!("{what} would take more work to canonicalise than the gateway allows"))?;
    *remaining -= spent * times;
    Ok(())
}

/// The canonical labels [`canonicalise`] gives the blank nodes of `quads`, with no budget.
#[cfg(test)]
pub(crate) fn canonical_labels(quads: &[LexicalQuad]) -> Vec<(BlankIdBuf, BlankIdBuf)> {
    canonicalise(quads, u64::MAX)
        .expect("no budget to spend")
        .0
}

/// An n-degree hash and the labels issued while computing it.
#[cfg(test)]
pub(crate) type NDegreeHash = (String, Vec<String>);

/// For each blank node of `quads` that shares its first-degree hash, the n-degree hash and the
/// labels this copy issues for it, and those `ssi-rdf`'s own `hash_n_degree_quads` gives, once
/// every other blank node has its canonical label, as at the start of canonicalisation.
#[cfg(test)]
pub(crate) fn n_degree_hashes(quads: &[LexicalQuad]) -> Vec<(NDegreeHash, NDegreeHash)> {
    let quads: Vec<_> = quads
        .iter()
        .map(|quad| quad.as_lexical_quad_ref())
        .collect();
    let mut state = normalization_state(&quads);
    let blank_nodes: Vec<&BlankId> = state
        .blank_node_to_quads
        .keys()
        .copied()
        .collect();
    let mut by_hash: BTreeMap<String, Vec<&BlankId>> = BTreeMap::new();
    for blank_node in blank_nodes {
        by_hash
            .entry(hash_first_degree_quads(&mut state, blank_node))
            .or_default()
            .push(blank_node);
    }
    for blank_nodes in by_hash
        .values()
        .filter(|blank_nodes| blank_nodes.len() == 1)
    {
        issue_identifier(&mut state.canonical_issuer, blank_nodes[0]);
    }
    let summary = |output: HashNDegreeQuadsOutput| {
        let labels = output
            .issuer
            .issued_identifiers
            .iter()
            .map(|(blank_node, label)| format!("{blank_node}={label}"))
            .collect();
        (output.hash, labels)
    };
    let mut hashes = Vec::new();
    for blank_node in by_hash
        .into_values()
        .filter(|blank_nodes| blank_nodes.len() > 1)
        .flatten()
    {
        let mut issuer = IdentifierIssuer::new("_:b".to_string());
        issue_identifier(&mut issuer, blank_node);
        let mut budget = Budget {
            remaining: u64::MAX,
            depth: 0,
            first_degree_cost: first_degree_costs(&state),
        };
        let counted = hash_n_degree_quads(&mut state, blank_node, &issuer, &mut budget).expect("no budget to spend");
        let ssi = ssi::rdf::urdna2015::hash_n_degree_quads(&mut state, blank_node, &mut issuer.clone())
            .expect("ssi-rdf hashes the blank node");
        hashes.push((summary(counted), summary(ssi)));
    }
    hashes
}

/// The canonical label canonicalisation gives each blank node of `quads`, as pairs of the blank
/// node and its label in the order they were issued, and the steps it took.
fn canonicalise(
    quads: &[LexicalQuad],
    budget: u64,
) -> Result<(Vec<(BlankIdBuf, BlankIdBuf)>, u64), BudgetSpent> {
    let quads: Vec<_> = quads
        .iter()
        .map(|quad| quad.as_lexical_quad_ref())
        .collect();
    let mut state = normalization_state(&quads);
    let mut budget = Budget {
        remaining: budget,
        depth: 0,
        first_degree_cost: first_degree_costs(&state),
    };
    let start = budget.remaining;
    let mut not_labelled: HashSet<&BlankId> = state
        .blank_node_to_quads
        .keys()
        .copied()
        .collect();
    let mut simple = true;
    while simple {
        simple = false;
        state
            .hash_to_blank_nodes
            .clear();
        for blank_node in &not_labelled {
            budget.spend(
                budget
                    .first_degree_cost
                    .get(blank_node)
                    .copied()
                    .unwrap_or(0),
            )?;
            let hash = hash_first_degree_quads(&mut state, blank_node);
            state
                .hash_to_blank_nodes
                .entry(hash)
                .or_default()
                .push(blank_node);
        }
        let unique: Vec<(String, &BlankId)> = state
            .hash_to_blank_nodes
            .iter()
            .filter(|(_, blank_nodes)| blank_nodes.len() == 1)
            .map(|(hash, blank_nodes)| (hash.clone(), blank_nodes[0]))
            .collect();
        for (hash, blank_node) in unique {
            issue_identifier(&mut state.canonical_issuer, blank_node);
            not_labelled.remove(blank_node);
            state
                .hash_to_blank_nodes
                .remove(&hash);
            simple = true;
        }
        for (_, blank_nodes) in state
            .hash_to_blank_nodes
            .clone()
        {
            let mut hash_path_list = Vec::new();
            for blank_node in blank_nodes {
                if state
                    .canonical_issuer
                    .find_issued_identifier(blank_node)
                    .is_some()
                {
                    continue;
                }
                let mut temporary_issuer = IdentifierIssuer::new("_:b".to_string());
                issue_identifier(&mut temporary_issuer, blank_node);
                hash_path_list.push(hash_n_degree_quads(&mut state, blank_node, &temporary_issuer, &mut budget)?);
            }
            hash_path_list.sort_by(|a, b| a.hash.cmp(&b.hash));
            for result in hash_path_list {
                for (blank_node, _) in result
                    .issuer
                    .issued_identifiers
                {
                    issue_identifier(&mut state.canonical_issuer, &blank_node);
                }
            }
        }
    }
    let labels = state
        .canonical_issuer
        .issued_identifiers
        .into_iter()
        .collect();
    Ok((labels, start - budget.remaining))
}

/// The state canonicalisation starts from: each blank node of `quads` with the statements it
/// appears in.
fn normalization_state<'a>(quads: &[LexicalQuadRef<'a>]) -> NormalizationState<'a> {
    let mut state = NormalizationState {
        blank_node_to_quads: Default::default(),
        hash_to_blank_nodes: Default::default(),
        canonical_issuer: IdentifierIssuer::new(CANONICAL_LABEL_PREFIX.to_string()),
    };
    for quad in quads {
        for blank_node in quad.blank_node_components() {
            state
                .blank_node_to_quads
                .entry(blank_node)
                .or_default()
                .push(*quad);
        }
    }
    state
}

/// The steps hashing each blank node's statements costs: one per statement, and one per
/// [`BYTES_PER_STEP`] of their N-Quads.
fn first_degree_costs<'a>(state: &NormalizationState<'a>) -> HashMap<&'a BlankId, u64> {
    state
        .blank_node_to_quads
        .iter()
        .map(|(blank_node, quads)| {
            let bytes: usize = quads
                .iter()
                .map(|quad| {
                    NQuadsStatement(&quad.into_owned())
                        .to_string()
                        .len()
                })
                .sum();
            (*blank_node, quads.len() as u64 + bytes as u64 / BYTES_PER_STEP)
        })
        .collect()
}

fn hash_n_degree_quads(
    state: &mut NormalizationState,
    blank_node: &BlankId,
    issuer: &IdentifierIssuer,
    budget: &mut Budget,
) -> Result<HashNDegreeQuadsOutput, BudgetSpent> {
    if budget.depth >= MAX_RECURSION_DEPTH {
        return Err(BudgetSpent);
    }
    budget.depth += 1;
    let output = hash_n_degree_quads_at_depth(state, blank_node, issuer, budget);
    budget.depth -= 1;
    output
}

fn hash_n_degree_quads_at_depth(
    state: &mut NormalizationState,
    blank_node: &BlankId,
    issuer: &IdentifierIssuer,
    budget: &mut Budget,
) -> Result<HashNDegreeQuadsOutput, BudgetSpent> {
    let quads = state
        .blank_node_to_quads
        .get(blank_node)
        .cloned()
        .unwrap_or_default();
    let cost = budget
        .first_degree_cost
        .get(blank_node)
        .copied()
        .unwrap_or(0);
    budget.spend(1 + cost)?;
    let mut issuer = issuer.clone();
    let mut hash_to_related: BTreeMap<String, Vec<&BlankId>> = BTreeMap::new();
    for quad in quads {
        for (related, position) in quad.blank_node_components_with_position() {
            if related != blank_node {
                let hashes_again = state
                    .canonical_issuer
                    .find_issued_identifier(related)
                    .is_none()
                    && issuer
                        .find_issued_identifier(related)
                        .is_none();
                if hashes_again {
                    budget.spend(
                        budget
                            .first_degree_cost
                            .get(related)
                            .copied()
                            .unwrap_or(0),
                    )?;
                }
                let hash = hash_related_blank_node(state, related, quad, &mut issuer, position);
                hash_to_related
                    .entry(hash)
                    .or_default()
                    .push(related);
            }
        }
    }
    let mut data_to_hash = String::new();
    for (related_hash, related) in hash_to_related {
        data_to_hash.push_str(&related_hash);
        budget.spend(orderings(related.len()).saturating_mul(related.len() as u64))?;
        let mut chosen_path = String::new();
        let mut chosen_issuer = None;
        for ordering in ordering_indices(related.len()) {
            let mut issuer_copy = issuer.clone();
            let mut path = String::new();
            let mut recursion_list: Vec<BlankIdBuf> = Vec::new();
            for related in ordering
                .into_iter()
                .map(|i| related[i])
            {
                if let Some(canonical) = state
                    .canonical_issuer
                    .find_issued_identifier(related)
                {
                    recursion_list.push(canonical.to_owned());
                } else {
                    if issuer_copy
                        .find_issued_identifier(related)
                        .is_none()
                    {
                        recursion_list.push(related.to_owned());
                    }
                    path.push_str(issue_identifier(&mut issuer_copy, related).as_str());
                }
            }
            for related in recursion_list {
                let result = hash_n_degree_quads(state, &related, &issuer_copy, budget)?;
                path.push_str(issue_identifier(&mut issuer_copy, &related).as_str());
                path.push('<');
                path.push_str(&result.hash);
                path.push('>');
                issuer_copy = result.issuer;
            }
            if chosen_path.is_empty() || path < chosen_path {
                chosen_path = path;
                chosen_issuer = Some(issuer_copy);
            }
        }
        data_to_hash.push_str(&chosen_path);
        if let Some(chosen) = chosen_issuer {
            issuer = chosen;
        }
    }
    let hash = Sha256::digest(data_to_hash.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(HashNDegreeQuadsOutput { hash, issuer })
}

/// How many orderings a list of `length` entries has, at most `u64::MAX`.
fn orderings(length: usize) -> u64 {
    (1..=length as u64).fold(1u64, u64::saturating_mul)
}

/// Every ordering of the indices `0..length`, in the order `combination` 0.1.5 produces them.
fn ordering_indices(length: usize) -> Vec<Vec<usize>> {
    if length == 0 {
        return vec![Vec::new()];
    }
    if length == 1 {
        return vec![vec![0]];
    }
    if length == 2 {
        return vec![vec![0, 1], vec![1, 0]];
    }
    let mut orderings = Vec::new();
    for shorter in ordering_indices(length - 1) {
        for position in 0..length {
            let mut ordering = shorter.clone();
            ordering.insert(position, length - 1);
            orderings.push(ordering);
        }
    }
    orderings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orderings_come_in_the_order_ssi_rdf_tries_them() {
        for length in 1..=6 {
            assert_eq!(ordering_indices(length), combination::permutate::index(length), "{length}");
            assert_eq!(ordering_indices(length).len() as u64, orderings(length), "{length}");
        }
    }

    #[test]
    fn an_empty_list_has_one_empty_ordering() {
        assert_eq!(ordering_indices(0), vec![Vec::<usize>::new()]);
    }

    #[test]
    fn orderings_of_a_long_list_saturate() {
        assert_eq!(orderings(25), u64::MAX);
    }
}
