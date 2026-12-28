package com.sesame.app.data.route

/**
 * The four native syscall families. `token` is the document's spelling; `wire`
 * is the historical GLK1 id, kept only for the cross-language catalog test and
 * old notes — the v4 document and the native JSON reader use the token.
 */
enum class RouteKind(val wire: UInt, val token: String) {
    TCP_ZEROCOPY(1u, "tcp_zerocopy"),
    SELECT_STACK(2u, "select_stack"),
    MULTICAST_WAITER(3u, "multicast_waiter"),
    SIGRETURN(4u, "sigreturn"),
}

/**
 * The explicit engine that owns a route candidate. Native syscalls, the timer
 * backend and the two Garnet/Diting variants are distinct engines: a boolean
 * `timer` flag cannot tell Garnet/Diting apart from native and must not decide
 * command dispatch or persistence.
 */
enum class RouteEngine {
    NATIVE,
    TIMER,
    CVE99491_ROOTSERVER,
    CVE99491_KSU,
    ;

    val isNative: Boolean get() = this == NATIVE
    val isTimer: Boolean get() = this == TIMER
    val isCve99491: Boolean get() = this == CVE99491_ROOTSERVER || this == CVE99491_KSU
    val cve99491KsuHandoff: Boolean get() = this == CVE99491_KSU
}
