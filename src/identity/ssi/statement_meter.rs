//! Measures the RDF statements a JSON-LD document turns into, while they are produced and before any
//! is kept, so the gateway can refuse a document whose statements would take more memory and work
//! than it allows without building them.
//!
//! The statements are produced by `linked-data`'s own traversal, the one `to_lexical_quads_with`
//! (what `ssi` calls to read a document as RDF) drives. Only the sink differs: each statement is
//! reduced to the length of its N-Quads line, the form `ssi` canonicalises, and the traversal stops
//! as soon as the lines would take more bytes than allowed or the statements nest deeper than
//! [`MAX_NESTING`].

use std::fmt::Write;

use linked_data::rdf_types::interpretation::{
    ReverseBlankIdInterpretation, ReverseIriInterpretation, ReverseLiteralInterpretation,
};
use linked_data::rdf_types::{InterpretationMut, RdfDisplay, Term};
use linked_data::{
    CowRdfTerm, GraphVisitor, LinkedData, LinkedDataGraph, LinkedDataPredicateObjects, LinkedDataResource,
    LinkedDataSubject, PredicateObjectsVisitor, ResourceInterpretation, SubjectVisitor, Visitor,
};
use ssi::rdf::LexicalInterpretation;

/// The deepest one statement may sit below the subject the traversal started from. Each level is a
/// node object, a list entry, a graph or an included node; the gateway's own documents reach a few.
pub(super) const MAX_NESTING: usize = 256;

/// Why the statements of a document were not measured to the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum Unmeasured {
    #[error("its statements would take more than {0} bytes")]
    TooLarge(u64),
    #[error("its statements nest more than {MAX_NESTING} levels deep")]
    TooDeep,
    #[error("it is not a graph of statements")]
    NotAGraph,
}

/// The statements of a document and the bytes of their N-Quads lines.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Measure {
    pub(super) statements: u64,
    pub(super) bytes: u64,
}

/// Measures the statements `value` turns into with a fresh blank node generator, the one `ssi`
/// uses, stopping with [`Unmeasured::TooLarge`] once their lines would take more than `max_bytes`.
pub(super) fn measure(
    value: &impl LinkedData<LexicalInterpretation, ()>,
    max_bytes: u64,
) -> Result<Measure, Unmeasured> {
    let mut interpretation = LexicalInterpretation::new((), ssi::rdf::generator::Blank::new());
    let mut meter = Meter {
        measure: Measure::default(),
        max_bytes,
        nesting: 0,
    };
    value.visit(Dataset {
        meter: &mut meter,
        interpretation: &mut interpretation,
    })?;
    Ok(meter.measure)
}

struct Meter {
    measure: Measure,
    max_bytes: u64,
    nesting: usize,
}

/// A term as it is written in an N-Quads line.
#[derive(Clone, Copy)]
struct Written {
    bytes: u64,
    literal: bool,
}

impl Meter {
    fn statement(
        &mut self,
        subject: Written,
        predicate: Written,
        object: Written,
        graph: Option<Written>,
    ) -> Result<(), Unmeasured> {
        if subject.literal || predicate.literal {
            return Err(Unmeasured::NotAGraph);
        }
        let graph = graph.map_or(0, |graph| 1 + graph.bytes);
        let line = subject.bytes + 1 + predicate.bytes + 1 + object.bytes + graph + " .\n".len() as u64;
        self.measure.statements += 1;
        self.measure.bytes += line;
        if self.measure.bytes > self.max_bytes {
            return Err(Unmeasured::TooLarge(self.max_bytes));
        }
        Ok(())
    }

    fn descend(&mut self) -> Result<(), Unmeasured> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            return Err(Unmeasured::TooDeep);
        }
        Ok(())
    }
}

fn written_length(term: impl RdfDisplay) -> u64 {
    struct Length(u64);
    impl Write for Length {
        fn write_str(
            &mut self,
            s: &str,
        ) -> std::fmt::Result {
            self.0 += s.len() as u64;
            Ok(())
        }
    }
    let mut length = Length(0);
    let _ = write!(length, "{}", term.rdf_display());
    length.0
}

/// How a resource is written, read the way `linked-data`'s lexical serialiser reads it: an
/// interpreted resource by its IRI, literal or blank node identifier, in that order, a resource with
/// no term by a fresh blank node identifier from `interpretation`.
fn written(
    interpretation: &mut LexicalInterpretation,
    resource: ResourceInterpretation<LexicalInterpretation, ()>,
) -> Result<Written, Unmeasured> {
    let lexical =
        |interpretation: &LexicalInterpretation,
         resource: &<LexicalInterpretation as linked_data::rdf_types::Interpretation>::Resource| {
            if let Some(iri) = interpretation
                .iris_of(resource)
                .next()
            {
                return Ok(Written {
                    bytes: written_length(iri),
                    literal: false,
                });
            }
            if let Some(literal) = interpretation
                .literals_of(resource)
                .next()
            {
                return Ok(Written {
                    bytes: written_length(literal),
                    literal: true,
                });
            }
            if let Some(blank) = interpretation
                .blank_ids_of(resource)
                .next()
            {
                return Ok(Written {
                    bytes: blank.as_str().len() as u64,
                    literal: false,
                });
            }
            Err(Unmeasured::NotAGraph)
        };
    match resource {
        ResourceInterpretation::Interpreted(resource) => lexical(interpretation, resource),
        ResourceInterpretation::Uninterpreted(None) => {
            let resource = interpretation.new_resource(&mut ());
            lexical(interpretation, &resource)
        }
        ResourceInterpretation::Uninterpreted(Some(term)) => Ok(match term {
            CowRdfTerm::Borrowed(Term::Id(id)) => Written {
                bytes: written_length(id),
                literal: false,
            },
            CowRdfTerm::Owned(Term::Id(id)) => Written {
                bytes: written_length(&id),
                literal: false,
            },
            CowRdfTerm::Borrowed(Term::Literal(literal)) => Written {
                bytes: written_length(literal.into_lexical(&())),
                literal: true,
            },
            CowRdfTerm::Owned(Term::Literal(literal)) => Written {
                bytes: written_length(literal.into_lexical(&())),
                literal: true,
            },
        }),
    }
}

struct Dataset<'a> {
    meter: &'a mut Meter,
    interpretation: &'a mut LexicalInterpretation,
}

struct Graph<'a> {
    meter: &'a mut Meter,
    interpretation: &'a mut LexicalInterpretation,
    graph: Option<Written>,
}

struct Properties<'a> {
    meter: &'a mut Meter,
    interpretation: &'a mut LexicalInterpretation,
    graph: Option<Written>,
    subject: Written,
}

struct Objects<'a> {
    meter: &'a mut Meter,
    interpretation: &'a mut LexicalInterpretation,
    graph: Option<Written>,
    subject: Written,
    predicate: Written,
    reverse: bool,
}

impl Visitor<LexicalInterpretation, ()> for Dataset<'_> {
    type Ok = ();
    type Error = Unmeasured;

    fn default_graph<T>(
        &mut self,
        value: &T,
    ) -> Result<(), Unmeasured>
    where
        T: ?Sized + LinkedDataGraph<LexicalInterpretation, ()>,
    {
        value.visit_graph(Graph {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: None,
        })
    }

    fn named_graph<T>(
        &mut self,
        value: &T,
    ) -> Result<(), Unmeasured>
    where
        T: ?Sized + LinkedDataResource<LexicalInterpretation, ()> + LinkedDataGraph<LexicalInterpretation, ()>,
    {
        let resource = value.interpretation(&mut (), self.interpretation);
        let graph = written(self.interpretation, resource)?;
        if graph.literal {
            return Err(Unmeasured::NotAGraph);
        }
        value.visit_graph(Graph {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: Some(graph),
        })
    }

    fn end(self) -> Result<(), Unmeasured> {
        Ok(())
    }
}

impl GraphVisitor<LexicalInterpretation, ()> for Graph<'_> {
    type Ok = ();
    type Error = Unmeasured;

    fn subject<T>(
        &mut self,
        value: &T,
    ) -> Result<(), Unmeasured>
    where
        T: ?Sized + LinkedDataResource<LexicalInterpretation, ()> + LinkedDataSubject<LexicalInterpretation, ()>,
    {
        let resource = value.interpretation(&mut (), self.interpretation);
        let subject = written(self.interpretation, resource)?;
        value.visit_subject(Properties {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: self.graph,
            subject,
        })
    }

    fn end(self) -> Result<(), Unmeasured> {
        Ok(())
    }
}

impl SubjectVisitor<LexicalInterpretation, ()> for Properties<'_> {
    type Ok = ();
    type Error = Unmeasured;

    fn predicate<L, T>(
        &mut self,
        predicate: &L,
        value: &T,
    ) -> Result<(), Unmeasured>
    where
        L: ?Sized + LinkedDataResource<LexicalInterpretation, ()>,
        T: ?Sized + LinkedDataPredicateObjects<LexicalInterpretation, ()>,
    {
        let resource = predicate.interpretation(&mut (), self.interpretation);
        let predicate = written(self.interpretation, resource)?;
        value.visit_objects(Objects {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: self.graph,
            subject: self.subject,
            predicate,
            reverse: false,
        })
    }

    fn reverse_predicate<L, T>(
        &mut self,
        predicate: &L,
        subjects: &T,
    ) -> Result<(), Unmeasured>
    where
        L: ?Sized + LinkedDataResource<LexicalInterpretation, ()>,
        T: ?Sized + LinkedDataPredicateObjects<LexicalInterpretation, ()>,
    {
        let resource = predicate.interpretation(&mut (), self.interpretation);
        let predicate = written(self.interpretation, resource)?;
        subjects.visit_objects(Objects {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: self.graph,
            subject: self.subject,
            predicate,
            reverse: true,
        })
    }

    fn graph<T>(
        &mut self,
        value: &T,
    ) -> Result<(), Unmeasured>
    where
        T: ?Sized + LinkedDataGraph<LexicalInterpretation, ()>,
    {
        if self.subject.literal {
            return Err(Unmeasured::NotAGraph);
        }
        self.meter.descend()?;
        value.visit_graph(Graph {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: Some(self.subject),
        })?;
        self.meter.nesting -= 1;
        Ok(())
    }

    fn include<T>(
        &mut self,
        value: &T,
    ) -> Result<(), Unmeasured>
    where
        T: ?Sized + LinkedDataResource<LexicalInterpretation, ()> + LinkedDataSubject<LexicalInterpretation, ()>,
    {
        let resource = value.interpretation(&mut (), self.interpretation);
        let subject = written(self.interpretation, resource)?;
        self.meter.descend()?;
        value.visit_subject(Properties {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: self.graph,
            subject,
        })?;
        self.meter.nesting -= 1;
        Ok(())
    }

    fn end(self) -> Result<(), Unmeasured> {
        Ok(())
    }
}

impl PredicateObjectsVisitor<LexicalInterpretation, ()> for Objects<'_> {
    type Ok = ();
    type Error = Unmeasured;

    fn object<T>(
        &mut self,
        value: &T,
    ) -> Result<(), Unmeasured>
    where
        T: ?Sized + LinkedDataResource<LexicalInterpretation, ()> + LinkedDataSubject<LexicalInterpretation, ()>,
    {
        let resource = value.interpretation(&mut (), self.interpretation);
        let object = written(self.interpretation, resource)?;
        match self.reverse {
            false => self
                .meter
                .statement(self.subject, self.predicate, object, self.graph)?,
            true => self
                .meter
                .statement(object, self.predicate, self.subject, self.graph)?,
        }
        self.meter.descend()?;
        value.visit_subject(Properties {
            meter: self.meter,
            interpretation: self.interpretation,
            graph: self.graph,
            subject: object,
        })?;
        self.meter.nesting -= 1;
        Ok(())
    }

    fn end(self) -> Result<(), Unmeasured> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use ssi::claims::vc::v2::syntax::JsonCredential;
    use ssi::json_ld::Expandable;
    use ssi::rdf::{AnyLdEnvironment, LdEnvironment, NQuadsStatement};

    use super::*;

    async fn loader() -> ssi::json_ld::ContextLoader {
        crate::identity::ssi::context::create_signature_environment(None)
            .await
            .unwrap()
            .json_ld_loader
    }

    /// A credential whose subject is `subject`, so it is expanded the way `ssi` expands a document.
    fn credential_about(subject: Value) -> JsonCredential {
        serde_json::from_value(json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": "did:example:issuer",
            "credentialSubject": subject,
        }))
        .expect("a credential")
    }

    /// The statements `ssi` builds for `credential` and the bytes of their N-Quads lines.
    async fn built_by_ssi(credential: &JsonCredential) -> Measure {
        let loader = loader().await;
        let mut ld = LdEnvironment::default();
        let expanded = credential
            .expand_with(&mut ld, &loader)
            .await
            .unwrap();
        let quads = ld
            .quads_of(&expanded)
            .unwrap();
        Measure {
            statements: quads.len() as u64,
            bytes: quads
                .iter()
                .map(|quad| {
                    NQuadsStatement(quad)
                        .to_string()
                        .len() as u64
                })
                .sum(),
        }
    }

    async fn measured(
        credential: &JsonCredential,
        max_bytes: u64,
    ) -> Result<Measure, Unmeasured> {
        let loader = loader().await;
        let mut ld = LdEnvironment::default();
        let expanded = credential
            .expand_with(&mut ld, &loader)
            .await
            .unwrap();
        measure(&expanded, max_bytes)
    }

    #[tokio::test]
    async fn measures_the_statements_ssi_builds_for_every_kind_of_node() {
        let shapes = [
            ("plain", json!({ "id": "did:example:subject", "https://vocab.example/name": "alpha" })),
            (
                "nested blank nodes",
                json!({ "https://vocab.example/a": { "https://vocab.example/b": { "https://vocab.example/c": 1 } } }),
            ),
            (
                "reverse",
                json!({ "@id": "https://vocab.example/s", "@reverse": { "https://vocab.example/p": [{ "@id": "https://vocab.example/o" }, { "https://vocab.example/q": true }] } }),
            ),
            (
                "graph",
                json!({ "@id": "https://vocab.example/g", "@graph": [{ "@id": "https://vocab.example/s", "https://vocab.example/p": "o" }, { "https://vocab.example/p": 2 }] }),
            ),
            (
                "anonymous graph",
                json!({ "https://vocab.example/holds": { "@graph": { "https://vocab.example/p": "o" } } }),
            ),
            (
                "included",
                json!({ "@id": "https://vocab.example/s", "@included": [{ "@id": "https://vocab.example/t", "https://vocab.example/p": 1 }, { "https://vocab.example/p": 2 }] }),
            ),
            (
                "list",
                json!({ "https://vocab.example/p": { "@list": [1, "a", { "@id": "https://vocab.example/x" }, { "https://vocab.example/q": 3 }] } }),
            ),
            ("empty list", json!({ "https://vocab.example/p": { "@list": [] } })),
            (
                "literals",
                json!({ "https://vocab.example/p": [
                    { "@value": "x", "@language": "en" },
                    { "@value": "5", "@type": "https://vocab.example/datatype" },
                    { "@value": { "a": [1, "b"] }, "@type": "@json" },
                    "line\n\"quoted\"\t\\ é",
                    1.5,
                    false
                ] }),
            ),
            (
                "type",
                json!({ "type": ["https://vocab.example/T", "https://vocab.example/U"], "https://vocab.example/p": "o" }),
            ),
            ("repeated values", json!({ "https://vocab.example/p": [0, 0, 0] })),
        ];
        for (name, subject) in shapes {
            let credential = credential_about(subject);
            let expected = built_by_ssi(&credential).await;

            let measure = measured(&credential, u64::MAX)
                .await
                .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));

            assert_eq!(measure, expected, "{name}");
        }
    }

    #[tokio::test]
    async fn stops_once_the_statements_take_more_bytes_than_allowed() {
        let iri = format!("https://vocab.example/{}", "a".repeat(10_000));
        let credential = credential_about(json!({ "@id": iri, "https://vocab.example/p": vec![0; 1_000] }));

        let refusal = measured(&credential, 100_000)
            .await
            .expect_err("about 10 MB of statements");

        assert_eq!(refusal, Unmeasured::TooLarge(100_000));
    }

    #[tokio::test]
    async fn stops_a_list_longer_than_the_nesting_allowed() {
        let credential = credential_about(json!({ "https://vocab.example/p": { "@list": vec![0; MAX_NESTING + 1] } }));

        let refusal = measured(&credential, u64::MAX)
            .await
            .expect_err("each entry of a list nests below the one before it");

        assert_eq!(refusal, Unmeasured::TooDeep);
    }

    #[tokio::test]
    async fn counts_graphs_and_included_nodes_as_nesting() {
        let list = json!({ "https://vocab.example/p": { "@list": vec![0; MAX_NESTING - 3] } });
        let within = credential_about(list.clone());
        let nested = credential_about(json!({
            "@id": "https://vocab.example/s",
            "@graph": [{ "@id": "https://vocab.example/g", "@included": [list] }],
        }));

        assert!(
            measured(&within, u64::MAX)
                .await
                .is_ok(),
            "the list alone is within the nesting allowed"
        );
        assert_eq!(
            measured(&nested, u64::MAX).await,
            Err(Unmeasured::TooDeep),
            "a graph and an included node each nest below the node holding them"
        );
    }

    #[tokio::test]
    async fn measures_a_list_within_the_nesting_allowed() {
        let credential = credential_about(json!({ "https://vocab.example/p": { "@list": vec![0; MAX_NESTING - 8] } }));

        let measure = measured(&credential, u64::MAX)
            .await
            .expect("within the nesting allowed");

        assert_eq!(measure, built_by_ssi(&credential).await);
    }
}
