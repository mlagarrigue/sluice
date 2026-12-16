// Package postgres speaks the PostgreSQL frontend/backend protocol, version 3,
// over the standard library alone. A connection keeps its session — the
// statement cache, the transaction in progress — and a batch's rows only until
// the next batch is read.
//
// It exists because database/sql cannot batch (docs/design/architecture.md,
// "`database/sql` does not fit"):
// its interface hands back one row at a time, which is the shape this library
// was built to escape. Reimplementing the wire protocol is what buys
// `= ANY($1)` over a thousand keys in one round trip, and binary COPY over a
// batch — the difference the gateway's measured ×11.9 is made of.
//
// # The user path
//
// [Connect] opens a connection with a recipe — [DialTCP], [DialTLS],
// [DialTLSDirect] or one of the caller's own — and authenticates it; the
// recipe is kept, so a context that ends mid-statement cancels it on the
// server. From there a [Conn] runs [Conn.Query] for rows as a [sluice.Source] of [Row]
// batches, [Conn.Exec] for statements without a result, [Conn.Begin] for a
// [Tx] with savepoints and SET LOCAL, and [Conn.CopyFrom] for binary COPY of
// a batch at a time. Parameters and results are binary: the Append* and
// Decode* functions of [pgtype] encode a Go value to the server's own
// representation and back, and its array codecs are what make
// `WHERE id = ANY($1)` with a thousand keys one round trip rather than a
// thousand. Each connection keeps a bounded statement cache, which
// [Config.StatementCacheSize] sizes or turns off; through it, a statement
// known to fit in one batch is read in one round trip ([FetchAuto]).
//
//	conn, err := postgres.Connect(ctx, postgres.DialTCP("127.0.0.1:5432"),
//		postgres.Config{User: "orders", Database: "orders"})
//	src := conn.Query(ctx, "SELECT id, total FROM orders WHERE id = ANY($1)",
//		[]postgres.Param{{OID: pgtype.OIDInt8Array,
//			Value: pgtype.AppendArray(nil, pgtype.Array[int64]{Elems: keys}, pgtype.Int8Codec())}},
//		postgres.QueryConfig{BatchRows: 1024, Columns: 2}) // the columns read below, by position
//	for b := range src.Stream() {
//		for _, row := range b.Items {
//			idBytes, isNull := row.Value(0) // column 0, as bytes, and whether it is NULL
//			// …
//		}
//	}
//	err = src.Err() // what could not travel inside the stream
//
// # Authentication
//
// SCRAM-SHA-256 is the default and needs nothing turned on. Cleartext
// password authentication is an explicit opt-in through
// [Config.AllowCleartextPassword], refused otherwise: the bytes on the
// wire are the credential, and only the caller knows whether the transport
// they handed over may carry one.
//
// # The wire layer is internal
//
// The protocol's framing and message layer lives in internal/pgwire and is
// not part of this package's API: a mistake at the message layer is a
// connection whose position in the protocol is unknown rather than an error
// that can be returned. A caller wants [Connect] and what hangs off a [Conn];
// [NewConn] exists for a transport the caller has already authenticated.
//
// The guide: docs/guide/postgres.md; every setting: docs/reference/postgres.md.
package postgres
