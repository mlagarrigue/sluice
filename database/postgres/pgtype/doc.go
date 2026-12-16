// Package pgtype converts Go values to PostgreSQL's binary representation and
// back, with no connection involved.
//
// Each type has an Append function, which writes a value at the end of a
// buffer the caller owns, and a function that reads one from the bytes the
// server sent: Decode, or Borrow for the three whose value is a view of those
// bytes and not a copy ([BorrowBytea], [BorrowJSON], [BorrowJSONB]). Types of
// one form share them: a cidr is read by [DecodeInet], an xml by
// [DecodeText]. The OID constants name the types a Parse message
// carries and a RowDescription reports. An array of any type is written by
// [AppendArray] and read by [DecodeArray], over the [Codec] of its elements,
// and a column that may hold NULL decodes into a [Null] of its type. [Numeric],
// [Interval], [Bits], [TimeOfDay] and [TimeTZ] hold what no Go type holds
// exactly.
//
//	buf := pgtype.AppendInt8(nil, 42) // int8's eight bytes, big-endian
//	n, err := pgtype.DecodeInt8(buf)  // 42
//	keys := pgtype.AppendArray(nil, pgtype.Array[int64]{Elems: []int64{1, 2, 3}},
//		pgtype.Int8Codec()) // an int8[], sent as OIDInt8Array
//
// The package is the codec of github.com/mlagarrigue/sluice/database/postgres
// and imports nothing of it: building a COPY payload, testing an encoding or
// writing a code generator needs no connection. What needs one stays there —
// the Scan functions read a batch of rows, and the COPY row framing belongs
// to the copy protocol.
//
// A Decode or Borrow function that returns [ErrCodec] has read bytes that do
// not match the type it was told they were, which means the stream and its
// description disagree, never that the data was merely surprising.
//
// The guide: docs/guide/postgres.md (Decoding); every type: docs/reference/postgres.md.
package pgtype
