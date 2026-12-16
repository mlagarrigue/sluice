// Package join holds the operators that materialise one side of their input:
// a hash join keeps its build side in a bounded table, a merge join and an
// interval join walk two ordered inputs with a bounded window of each, and
// ZipLongest pairs two streams by position.
//
// Each of them retains elements between batches, which is why they live here
// and not in the core: the core's operators hold nothing beyond the batch in
// flight. What the elements borrow is not copied: a type that views its batch's
// storage, as a row of the postgres package does, is decoded first
// ([sluice.Convert]). The cost of each is stated in its documentation, and the bound that
// keeps it finite — BuildLimit, or the input's ordering — is a required
// argument rather than an option. Decisions: docs/design/adr/0004-merge-join-signature.md
// and docs/design/adr/0016-hash-join-bound.md.
//
// The guide: docs/guide/operators.md.
package join
