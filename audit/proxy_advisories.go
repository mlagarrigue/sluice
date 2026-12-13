package audit

// ngxAdvisory is an nginx security advisory as nginx.org lists it.
type ngxAdvisory struct {
	ID         string
	Summary    string
	Vulnerable string // the ranges found vulnerable, "1.5.13-1.27.0, …"
	// Fixed are the releases that are not: "1.26.2" covers it and its later
	// patches, and the highest one every later release.
	Fixed string
	// Reach are the directives without which the flaw is not reached, all of
	// them in effect for one request; none when any configuration may. Each
	// is written "name", set to anything but off, or "name expression", one
	// of its arguments matching the regular expression, or several of those,
	// " | " between them, any one of which is enough. One of the stream or of
	// the mail block is "stream/name", "mail/name"; "tls1.3" is a server that
	// offers it.
	Reach []string
	// When is what the flaw needs besides and the audit does not read: of the
	// platform, of a page, of how the directives combine. The flaw is then
	// never said to be reached.
	When string
	// Unless is a directive, written as in Reach, that closes the flaw where
	// it is in effect.
	Unless string
}

// ngxAdvisories are those of https://nginx.org/en/security_advisories.html
// as of 2026-12-13, with what reaches each taken from its advisory and from
// https://nginx.org/en/CHANGES: a release alone says a flaw is present, not
// that it is reachable. CVE-2025-53859 is fixed in 1.28.1 as well, which
// CHANGES-1.28 says and the page leaves out. Not here: the flaws of nginx on
// Windows (CVE-2011-4963, CVE-2010-2266, CVE-2010-2263, CORE-2010-0121),
// and CVE-2009-4487, log lines kept as the client wrote them, which no
// release changes.
var ngxAdvisories = []ngxAdvisory{
	{
		ID: "CVE-2026-137663", Vulnerable: "0.8.21-1.31.10", Fixed: "1.31.11, 1.30.9",
		Summary: "a subrequest made while the request's body is discarded frees the request twice and stops the worker",
		Reach: []string{"ssi | mirror | auth_request | add_before_body | add_after_body | slice [1-9] | js_content | " +
			"proxy_cache_background_update | fastcgi_cache_background_update | uwsgi_cache_background_update | scgi_cache_background_update"},
	},
	{
		ID: "CVE-2026-141128", Vulnerable: "1.13.0-1.31.10", Fixed: "1.31.11, 1.30.9",
		Summary: "a TLS 1.3 client with a write left pending as its connection goes idle stops the worker",
		Reach:   []string{"tls1.3"},
	},
	{
		ID: "CVE-2026-141132", Vulnerable: "1.23.0-1.31.10", Fixed: "1.31.11, 1.30.9",
		Summary: "a crafted request overflows a buffer on its way to a FastCGI, SCGI or uwsgi server",
		Reach:   []string{"underscores_in_headers ^on$", "fastcgi_pass | scgi_pass | uwsgi_pass"},
	},
	{
		ID: "CVE-2026-141133", Vulnerable: "0.7.44-1.31.10", Fixed: "1.31.11, 1.30.9",
		Summary: "memory of the worker is sent to a client through $document_root",
		Reach:   []string{"root \\$ | alias \\$"},
		When:    "the variable may hold a null character and $document_root is sent to the client",
	},
	{
		ID: "CVE-2026-141135", Vulnerable: "1.25.0-1.31.10", Fixed: "1.31.11, 1.30.9",
		Summary: "an HTTP/3 handshake that waits for OCSP uses its connection once freed",
		Reach:   []string{"listen ^quic$", "ssl_stapling | ssl_ocsp"},
	},
	{
		ID: "CVE-2026-141138", Vulnerable: "1.21.4-1.31.10", Fixed: "1.31.11, 1.30.9",
		Summary: "a crafted mp4 file makes the worker write past the end of a buffer",
		Reach:   []string{"mp4"},
	},
	{
		ID: "CVE-2026-132779", Vulnerable: "1.21.4-1.31.9", Fixed: "1.31.10, 1.30.8",
		Summary: "a TLS 1.3 client that sends early data keeps a worker busy for ever",
		Reach:   []string{"ssl_early_data ^on$"},
	},
	{
		ID: "CVE-2026-123634", Vulnerable: "0.6.18-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "a name resolved by a request and its subrequest at once is used once freed",
		Reach:   []string{"resolver", "proxy_pass \\$ | fastcgi_pass \\$ | uwsgi_pass \\$ | scgi_pass \\$ | grpc_pass \\$", "ssi | mirror"},
		When:    "a subrequest resolves the name its request does",
	},
	{
		ID: "CVE-2026-123007", Vulnerable: "1.9.5-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "an HTTP/2 client overflows the flow control window, then a buffer",
		Reach:   []string{"listen ^http2$ | http2"},
	},
	{
		ID: "CVE-2026-121810", Vulnerable: "1.25.0-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "an HTTP/3 connection is used once freed when a worker runs out of connections",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2026-123633", Vulnerable: "1.19.7-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "an HTTP/2 connection is used once freed when a worker runs out of connections",
		Reach:   []string{"listen ^http2$ | http2", "proxy_pass | fastcgi_pass | uwsgi_pass | scgi_pass | grpc_pass | memcached_pass"},
	},
	{
		ID: "CVE-2026-118899", Vulnerable: "1.13.0-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "a TLS 1.3 client that sends a body locks a worker in a loop",
		Reach:   []string{"tls1.3"},
	},
	{
		ID: "CVE-2026-113425", Vulnerable: "0.5.33-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "the mail proxy uses memory once freed",
		Reach:   []string{"mail/server"},
	},
	{
		ID: "CVE-2026-120993", Vulnerable: "1.31.4-1.31.8", Fixed: "1.31.9",
		Summary: "a short TLS handshake stops a worker that sends the PROXY protocol, version 2",
		Reach:   []string{"stream/proxy_protocol ^v2$", "stream/ssl_certificate \\$"},
	},
	{
		ID: "CVE-2026-125283", Vulnerable: "0.9.6-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "captures of a map and of try_files overflow a buffer under alias",
		Reach:   []string{"alias", "try_files", "map ^~"},
		When:    "try_files uses the map's variable and captures",
	},
	{
		ID: "CVE-2026-120967", Vulnerable: "1.25.5-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "client certificates are checked with the default server's configuration, not the named one's",
		Reach:   []string{"stream/ssl_verify_client", "stream/server_name"},
		When:    "the server that asks for certificates is not the default one of its address",
	},
	{
		ID: "CVE-2026-123640", Vulnerable: "1.15.2-1.31.8", Fixed: "1.31.9, 1.30.7",
		Summary: "a malformed ClientHello gives ssl_preread a name the server behind does not read",
		Reach:   []string{"stream/ssl_preread ^on$"},
	},
	{
		ID: "CVE-2026-15176", Vulnerable: "0.1.29-1.31.6", Fixed: "1.31.7, 1.30.6",
		Summary: "a path rewritten under alias overflows a buffer",
		Reach:   []string{"alias", "rewrite"},
		When:    "$request_filename is used once the request is rewritten",
	},
	{
		ID: "CVE-2026-93479", Vulnerable: "1.31.2-1.31.6, 1.30.0-1.30.5", Fixed: "1.31.7, 1.30.6",
		Summary: "a string with variables is written past the end of its buffer",
		When:    "a string of the configuration uses the captures of a regular expression that a variable of the same string evaluates again, a map's above all",
	},
	{
		ID: "CVE-2026-95101", Vulnerable: "1.25.0-1.31.6", Fixed: "1.31.7, 1.30.6",
		Summary: "an HTTP/3 client hides data in a frame that is read as the request's body",
		Reach:   []string{"listen ^quic$", "proxy_pass | fastcgi_pass | uwsgi_pass | scgi_pass | grpc_pass | memcached_pass"},
		Unless:  "proxy_request_buffering ^off$",
	},
	{
		ID: "CVE-2026-97629", Vulnerable: "1.23.2-1.31.6", Fixed: "1.31.7, 1.30.6",
		Summary: "a TLS session is forged with a ticket key left unset",
		Reach:   []string{"ssl_session_cache ^shared: | stream/ssl_session_cache ^shared:"},
		Unless:  "ssl_session_ticket_key | ssl_session_tickets ^off$ | stream/ssl_session_ticket_key | stream/ssl_session_tickets ^off$",
	},
	{
		ID: "CVE-2026-97205", Vulnerable: "0.8.11-1.31.6", Fixed: "1.31.7, 1.30.6",
		Summary: "a page of server-side includes read by asynchronous I/O uses its request once freed",
		Reach:   []string{"aio", "ssi"},
		When:    "a page holds an include virtual",
	},
	{
		ID: "CVE-2026-90439", Vulnerable: "1.29.2-1.31.5", Fixed: "1.31.6, 1.30.5",
		Summary: "an HTTP/3 handshake overflows a buffer",
		Reach:   []string{"listen ^quic$"},
		When:    "nginx runs with OpenSSL 3.5.0 or an older one",
	},
	{
		ID: "CVE-2026-42533", Vulnerable: "0.9.6-1.31.2", Fixed: "1.31.3, 1.30.4",
		Summary: "a string with a regex map's captures is written past the end of its buffer",
		When:    "a string of the configuration uses the captures of a regular expression that a variable of the same string evaluates again, a map's above all",
	},
	{
		ID: "CVE-2026-60005", Vulnerable: "1.15.8-1.31.2", Fixed: "1.31.3, 1.30.4",
		Summary: "a slice or a background update of the cache reads captures never set",
		Reach:   []string{"slice [1-9] | proxy_cache_background_update | fastcgi_cache_background_update | uwsgi_cache_background_update | scgi_cache_background_update"},
		When:    "the request uses unnamed captures, $1 and the like",
	},
	{
		ID: "CVE-2026-56434", Vulnerable: "0.8.11-1.31.2", Fixed: "1.31.3, 1.30.4",
		Summary: "the answer of a proxied server with server-side includes is used once freed",
		Reach:   []string{"ssi", "proxy_pass", "proxy_buffering ^off$"},
	},
	{
		ID: "CVE-2026-42530", Vulnerable: "1.31.0-1.31.1", Fixed: "1.31.2",
		Summary: "an HTTP/3 client opens the same stream twice and has it used once freed",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2026-42055", Vulnerable: "1.13.10-1.31.1", Fixed: "1.31.2, 1.30.3",
		Summary: "large headers overflow a buffer on their way to an HTTP/2 or gRPC server",
		Reach:   []string{"grpc_pass | proxy_http_version ^2$", "ignore_invalid_headers ^off$", "large_client_header_buffers"},
		When:    "a buffer of large_client_header_buffers is larger than 2 MB",
	},
	{
		ID: "CVE-2026-48142", Vulnerable: "0.3.50-1.31.1", Fixed: "1.31.2, 1.30.3",
		Summary: "a page converted from UTF-8 is read past the end of its buffer",
		Reach:   []string{"source_charset ^utf-8$", "charset"},
	},
	{
		ID: "CVE-2026-9256", Vulnerable: "0.1.17-1.31.0", Fixed: "1.31.1, 1.30.2",
		Summary: "a rewrite whose captures overlap writes past the end of a buffer",
		Reach:   []string{"rewrite"},
		When:    "captures of its expression overlap and its replacement uses several",
	},
	{
		ID: "CVE-2026-42926", Vulnerable: "1.29.4-1.30.0", Fixed: "1.31.0, 1.30.1",
		Summary: "a client writes HTTP/2 frames of its own to the proxied server",
		Reach:   []string{"proxy_http_version ^2$", "proxy_set_body"},
	},
	{
		ID: "CVE-2026-42945", Vulnerable: "0.6.27-1.30.0", Fixed: "1.31.0, 1.30.1",
		Summary: "a rewrite followed by another writes past the end of a buffer",
		Reach:   []string{"rewrite"},
		When:    "its replacement holds a ? and a rewrite, an if or a set that follows uses an unnamed capture",
	},
	{
		ID: "CVE-2026-42946", Vulnerable: "0.8.42-1.30.0", Fixed: "1.31.0, 1.30.1",
		Summary: "a crafted answer of an SCGI or uwsgi server is read past its end",
		Reach:   []string{"scgi_pass | uwsgi_pass"},
	},
	{
		ID: "CVE-2026-42934", Vulnerable: "0.3.50-1.30.0", Fixed: "1.31.0, 1.30.1",
		Summary: "a proxied page converted from UTF-8 is read past the end of its buffer",
		Reach:   []string{"source_charset", "charset", "proxy_pass", "proxy_buffering ^off$"},
	},
	{
		ID: "CVE-2026-40460", Vulnerable: "1.25.0-1.30.0", Fixed: "1.31.0, 1.30.1",
		Summary: "an HTTP/3 client passes for another address",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2026-40701", Vulnerable: "1.19.0-1.30.0", Fixed: "1.31.0, 1.30.1",
		Summary: "the check of a client's certificate by OCSP uses memory once freed",
		Reach:   []string{"ssl_ocsp", "ssl_verify_client"},
	},
	{
		ID: "CVE-2026-27654", Vulnerable: "0.5.13-1.29.6", Fixed: "1.29.7, 1.28.3",
		Summary: "a WebDAV COPY or MOVE overflows a buffer and leaves the document root",
		Reach:   []string{"dav_methods ^(copy|move)$", "alias"},
		When:    "the location is a prefix, not a regular expression",
	},
	{
		ID: "CVE-2026-27784", Vulnerable: "1.1.19-1.29.6", Fixed: "1.29.7, 1.28.3",
		Summary: "a crafted mp4 file is read and written past the end of a buffer",
		Reach:   []string{"mp4"},
		When:    "nginx runs on a 32-bit platform",
	},
	{
		ID: "CVE-2026-32647", Vulnerable: "1.1.19-1.29.6", Fixed: "1.29.7, 1.28.3",
		Summary: "a crafted mp4 file is read and written past the end of a buffer",
		Reach:   []string{"mp4"},
	},
	{
		ID: "CVE-2026-27651", Vulnerable: "0.5.15-1.29.6", Fixed: "1.29.7, 1.28.3",
		Summary: "a mail client that tries CRAM-MD5 or APOP again stops the worker",
		Reach:   []string{"mail/pop3_auth ^(apop|cram-md5)$ | mail/imap_auth ^cram-md5$ | mail/smtp_auth ^cram-md5$"},
		When:    "the authentication server lets a client try again (Auth-Wait)",
	},
	{
		ID: "CVE-2026-28753", Vulnerable: "0.6.27-1.29.6", Fixed: "1.29.7, 1.28.3",
		Summary: "the DNS name of a mail client writes headers of its own to the authentication server",
		Reach:   []string{"mail/resolver"},
		When:    "a server of the mail block proxies SMTP",
	},
	{
		ID: "CVE-2026-28755", Vulnerable: "1.27.2-1.29.6", Fixed: "1.29.7, 1.28.3",
		Summary: "a client certificate that OCSP says revoked is accepted",
		Reach:   []string{"stream/ssl_ocsp", "stream/ssl_verify_client"},
	},
	{
		ID: "CVE-2026-1642", Vulnerable: "1.3.0-1.29.4", Fixed: "1.29.5, 1.28.2",
		Summary: "a man in the middle writes plain text into the answer of a server proxied over TLS",
		Reach:   []string{"proxy_pass ^(https:|\\$) | grpc_pass ^(grpcs:|\\$) | uwsgi_pass ^(suwsgi:|\\$) | stream/proxy_ssl ^on$"},
	},
	{
		ID: "CVE-2025-53859", Vulnerable: "0.7.22-1.29.0", Fixed: "1.29.1, 1.28.1",
		Summary: "a login without authentication sends memory of the worker to the authentication server",
		Reach:   []string{"mail/smtp_auth ^none$"},
		When:    "the authentication server lets a client try again (Auth-Wait)",
	},
	{
		ID: "CVE-2025-23419", Vulnerable: "1.11.4-1.27.3", Fixed: "1.27.4, 1.26.3",
		Summary: "a TLS session of one server is taken up with another, whose client certificates are not checked",
		Reach:   []string{"ssl_verify_client | stream/ssl_verify_client", "tls1.3 | stream/tls1.3"},
		When:    "servers share an address and a port, and the default one asks for certificates",
	},
	{
		ID: "CVE-2024-7347", Vulnerable: "1.5.13-1.27.0", Fixed: "1.27.1, 1.26.2",
		Summary: "a crafted mp4 file makes the worker over-read and may crash it",
		Reach:   []string{"mp4"},
	},
	{
		ID: "CVE-2024-32760", Vulnerable: "1.25.0-1.25.5, 1.26.0-1.26.0", Fixed: "1.27.0, 1.26.1",
		Summary: "crafted HTTP/3 instructions write past the end of a buffer",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2024-31079", Vulnerable: "1.25.0-1.25.5, 1.26.0-1.26.0", Fixed: "1.27.0, 1.26.1",
		Summary: "a crafted HTTP/3 session overflows the stack or uses memory once freed",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2024-35200", Vulnerable: "1.25.0-1.25.5, 1.26.0-1.26.0", Fixed: "1.27.0, 1.26.1",
		Summary: "a crafted HTTP/3 request stops the worker",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2024-34161", Vulnerable: "1.25.0-1.25.5, 1.26.0-1.26.0", Fixed: "1.27.0, 1.26.1",
		Summary: "crafted QUIC packets have memory of the worker sent",
		Reach:   []string{"listen ^quic$"},
		When:    "the network carries packets over 4,096 bytes",
	},
	{
		ID: "CVE-2024-24989", Vulnerable: "1.25.3-1.25.3", Fixed: "1.25.4",
		Summary: "a crafted HTTP/3 session stops the worker",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2024-24990", Vulnerable: "1.25.0-1.25.3", Fixed: "1.25.4",
		Summary: "a crafted HTTP/3 session uses memory once freed",
		Reach:   []string{"listen ^quic$"},
	},
	{
		ID: "CVE-2022-41741", Vulnerable: "1.1.3-1.23.1, 1.0.7-1.0.15", Fixed: "1.23.2, 1.22.1",
		Summary: "a crafted mp4 file corrupts the worker's memory",
		Reach:   []string{"mp4"},
	},
	{
		ID: "CVE-2022-41742", Vulnerable: "1.1.3-1.23.1, 1.0.7-1.0.15", Fixed: "1.23.2, 1.22.1",
		Summary: "a crafted mp4 file has memory of the worker sent",
		Reach:   []string{"mp4"},
	},
	{
		ID: "CVE-2021-23017", Vulnerable: "0.6.18-1.20.0", Fixed: "1.21.0, 1.20.1",
		Summary: "a forged DNS answer writes one byte past the end of a buffer",
		Reach:   []string{"resolver | stream/resolver | mail/resolver"},
	},
	{
		ID: "CVE-2019-9511", Vulnerable: "1.9.5-1.17.2", Fixed: "1.17.3, 1.16.1",
		Summary: "an HTTP/2 client that updates its window in small steps keeps the worker busy",
		Reach:   []string{"listen ^http2$ | http2"},
	},
	{
		ID: "CVE-2019-9513", Vulnerable: "1.9.5-1.17.2", Fixed: "1.17.3, 1.16.1",
		Summary: "an HTTP/2 client that changes its priorities keeps the worker busy",
		Reach:   []string{"listen ^http2$ | http2"},
	},
	{
		ID: "CVE-2019-9516", Vulnerable: "1.9.5-1.17.2", Fixed: "1.17.3, 1.16.1",
		Summary: "an HTTP/2 client that sends empty headers fills the memory",
		Reach:   []string{"listen ^http2$ | http2"},
	},
	{
		ID: "CVE-2018-16843", Vulnerable: "1.9.5-1.15.5", Fixed: "1.15.6, 1.14.1",
		Summary: "an HTTP/2 client fills the memory",
		Reach:   []string{"listen ^http2$ | http2"},
	},
	{
		ID: "CVE-2018-16844", Vulnerable: "1.9.5-1.15.5", Fixed: "1.15.6, 1.14.1",
		Summary: "an HTTP/2 client keeps the worker busy",
		Reach:   []string{"listen ^http2$ | http2"},
	},
	{
		ID: "CVE-2018-16845", Vulnerable: "1.1.3-1.15.5, 1.0.7-1.0.15", Fixed: "1.15.6, 1.14.1",
		Summary: "a crafted mp4 file has memory of the worker sent",
		Reach:   []string{"mp4"},
	},
	{
		ID: "CVE-2017-7529", Vulnerable: "0.5.6-1.13.2", Fixed: "1.13.3, 1.12.1",
		Summary: "a crafted range has what stands before a cached file sent",
		Reach:   []string{"server"},
		Unless:  "max_ranges ^0$",
	},
	{
		ID: "CVE-2016-4450", Vulnerable: "1.3.9-1.11.0", Fixed: "1.11.1, 1.10.1",
		Summary: "a crafted body saved to a temporary file stops the worker",
		Reach:   []string{"proxy_pass | fastcgi_pass | uwsgi_pass | scgi_pass | grpc_pass | memcached_pass | dav_methods"},
	},
	{
		ID: "CVE-2016-0742", Vulnerable: "0.6.18-1.9.9", Fixed: "1.9.10, 1.8.1",
		Summary: "a forged DNS answer stops the worker",
		Reach:   []string{"resolver | stream/resolver | mail/resolver"},
	},
	{
		ID: "CVE-2016-0746", Vulnerable: "0.6.18-1.9.9", Fixed: "1.9.10, 1.8.1",
		Summary: "a CNAME in a DNS answer is used once freed",
		Reach:   []string{"resolver | stream/resolver | mail/resolver"},
	},
	{
		ID: "CVE-2016-0747", Vulnerable: "0.6.18-1.9.9", Fixed: "1.9.10, 1.8.1",
		Summary: "a chain of CNAME is followed without a limit",
		Reach:   []string{"resolver | stream/resolver | mail/resolver"},
	},
	{
		ID: "CVE-2014-3616", Vulnerable: "0.5.6-1.7.4", Fixed: "1.7.5, 1.6.2",
		Summary: "a TLS session of one server is taken up with another",
		Reach:   []string{"ssl_session_cache ^shared: | ssl_session_ticket_key"},
		When:    "several servers share the cache or the key",
	},
	{
		ID: "CVE-2014-3556", Vulnerable: "1.5.6-1.7.3", Fixed: "1.7.4, 1.6.1",
		Summary: "a command sent before STARTTLS runs after it, as the client's own",
		Reach:   []string{"mail/starttls ^(on|only)$"},
		When:    "a server of the mail block proxies SMTP",
	},
	{
		ID: "CVE-2014-0133", Vulnerable: "1.3.15-1.5.11", Fixed: "1.5.12, 1.4.7",
		Summary: "a crafted SPDY request overflows a buffer",
		Reach:   []string{"listen ^spdy$"},
	},
	{
		ID: "CVE-2014-0088", Vulnerable: "1.5.10-1.5.10", Fixed: "1.5.11",
		Summary: "a crafted SPDY request corrupts the worker's memory",
		Reach:   []string{"listen ^spdy$"},
		When:    "nginx runs on a 32-bit platform",
	},
	{
		ID: "CVE-2013-4547", Vulnerable: "0.8.41-1.5.6", Fixed: "1.5.7, 1.4.4",
		Summary: "a space in a request's path passes the restrictions of its location",
		Reach:   []string{"server"},
	},
	{
		ID: "CVE-2013-2070", Vulnerable: "1.1.4-1.2.8, 1.3.9-1.4.0", Fixed: "1.5.0, 1.4.1, 1.2.9",
		Summary: "a crafted answer of a proxied server has memory of the worker sent",
		Reach:   []string{"proxy_pass"},
		When:    "the proxied server is not one to trust",
	},
	{
		ID: "CVE-2013-2028", Vulnerable: "1.3.9-1.4.0", Fixed: "1.5.0, 1.4.1",
		Summary: "a crafted request overflows the stack",
		Reach:   []string{"server"},
	},
	{
		ID: "CVE-2012-2089", Vulnerable: "1.1.3-1.1.18, 1.0.7-1.0.14", Fixed: "1.1.19, 1.0.15",
		Summary: "a crafted mp4 file overflows a buffer",
		Reach:   []string{"mp4"},
	},
	{
		ID: "CVE-2012-1180", Vulnerable: "0.1.0-1.1.16", Fixed: "1.1.17, 1.0.14",
		Summary: "a crafted answer of a proxied server has memory of the worker sent",
		Reach:   []string{"proxy_pass | fastcgi_pass | uwsgi_pass | scgi_pass | grpc_pass | memcached_pass"},
		When:    "the proxied server is not one to trust",
	},
	{
		ID: "CVE-2011-4315", Vulnerable: "0.6.18-1.1.7", Fixed: "1.1.8, 1.0.10",
		Summary: "a long DNS answer overflows a buffer",
		Reach:   []string{"resolver | stream/resolver | mail/resolver"},
	},
	{
		ID: "CVE-2009-3555", Vulnerable: "0.1.0-0.8.22", Fixed: "0.8.23, 0.7.64",
		Summary: "a man in the middle starts a TLS session that its victim goes on with",
		Reach:   []string{"listen ^ssl$ | ssl"},
	},
	{
		ID: "CVE-2009-3898", Vulnerable: "0.1.0-0.8.16", Fixed: "0.8.17, 0.7.63",
		Summary: "a WebDAV COPY or MOVE leaves the document root",
		Reach:   []string{"dav_methods ^(copy|move)$"},
	},
	{
		ID: "CVE-2009-2629", Vulnerable: "0.1.0-0.8.14", Fixed: "0.8.15, 0.7.62, 0.6.39, 0.5.38",
		Summary: "a crafted request's path is written before its buffer",
		Reach:   []string{"server"},
	},
	{
		ID: "CVE-2009-3896", Vulnerable: "0.1.0-0.8.13", Fixed: "0.8.14, 0.7.62, 0.6.39, 0.5.38",
		Summary: "a long request's path stops the worker",
		Reach:   []string{"server"},
	},
}
