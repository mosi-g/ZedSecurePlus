package dev.cluvex.zedsecure.domain.config

/** DoH preset servers, the same list and order as SlipNet's DoH
 * profile screen (29 presets). */
object DohPresets {
    data class Server(val name: String, val url: String)

    val SERVERS = listOf(
        Server("Google", "https://dns.google/dns-query"),
        Server("Cloudflare", "https://cloudflare-dns.com/dns-query"),
        Server("Quad9", "https://dns.quad9.net/dns-query"),
        Server("OpenDNS", "https://doh.opendns.com/dns-query"),
        Server("CleanBrowsing", "https://doh.cleanbrowsing.org/doh/security-filter/"),
        Server("Canadian Shield", "https://private.canadianshield.cira.ca/dns-query"),
        Server("Mullvad", "https://base.dns.mullvad.net/dns-query"),
        Server("Applied Privacy", "https://doh.applied-privacy.net/query"),
        Server("Digitale Gesellschaft", "https://dns.digitale-gesellschaft.ch/dns-query"),
        Server("DNS.SB", "https://doh.dns.sb/dns-query"),
        Server("42l Association", "https://doh.42l.fr/dns-query"),
        Server("Andrews & Arnold", "https://dns.aa.net.uk/dns-query"),
        Server("IIJ Japan", "https://public.dns.iij.jp/dns-query"),
        Server("DNS for Family", "https://dns-doh.dnsforfamily.com/dns-query"),
        Server("Rethink DNS", "https://sky.rethinkdns.com/dns-query"),
        Server("JoinDNS4EU", "https://unfiltered.joindns4.eu/dns-query"),
        Server("AdGuard DNS", "https://dns.adguard.com/dns-query"),
        Server("AdGuard Unfiltered", "https://unfiltered.adguard-dns.com/dns-query"),
        Server("Cloudflare Security", "https://security.cloudflare-dns.com/dns-query"),
        Server("Cloudflare Family", "https://family.cloudflare-dns.com/dns-query"),
        Server("CleanBrowsing Family", "https://doh.cleanbrowsing.org/doh/family-filter/"),
        Server("DNS4EU Protective", "https://protective.joindns4.eu/dns-query"),
        Server("Cisco Umbrella", "https://doh.umbrella.com/dns-query"),
        Server("Mozilla DNS", "https://mozilla.cloudflare-dns.com/dns-query"),
        Server("Mullvad DoH", "https://doh.mullvad.net/dns-query"),
        Server("AliDNS", "https://dns.alidns.com/dns-query"),
        Server("Control D", "https://freedns.controld.com/p0"),
        Server("UncensoredDNS", "https://unicast.uncensoreddns.org/dns-query"),
        Server("ComSS", "https://dns.comss.one/dns-query"),
    )
}
