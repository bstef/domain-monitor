<?php

namespace App\Services\Channels;

/**
 * Decides whether a webhook address may be called.
 *
 * A webhook address is typed in by a user, and the server is the one that calls it. Without a
 * check, a user could make the server reach what only the server can reach: its own loopback
 * services, the local network, or a cloud provider's metadata address. So an address is checked
 * when it is saved, and again right before every request, because a channel may have been stored
 * before this check existed (or by an import), and because a host name can point somewhere else
 * tomorrow.
 *
 * Private and loopback addresses can be allowed with WEBHOOK_ALLOW_PRIVATE=true in .env, for a
 * webhook receiver on the same network (n8n, a self-hosted Mattermost). Link-local addresses,
 * which is where cloud metadata lives, stay refused.
 */
class WebhookUrl
{
    /** Client options for every webhook channel. A redirect could lead to an address that was not checked. */
    public const CLIENT_OPTIONS = [
        'timeout' => 10,
        'allow_redirects' => false,
    ];

    /** Channel types whose address is a webhook URL */
    public const TYPES = ['webhook', 'discord', 'slack', 'mattermost'];

    private const DISCORD_HOSTS = ['discord.com', 'discordapp.com', 'ptb.discord.com', 'canary.discord.com'];
    private const SLACK_HOSTS = ['hooks.slack.com', 'hooks.slack-gov.com'];

    /** Never called, whatever the setting says */
    private const REFUSED = [
        '0.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
        '::/128', 'fe80::/10', 'ff00::/8',
    ];

    /** Called only with WEBHOOK_ALLOW_PRIVATE */
    private const PRIVATE = [
        '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
        '100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15',
        '::1/128', 'fc00::/7',
    ];

    /**
     * Why the address may not be used, or null when it may
     *
     * @param string $type Channel type: webhook, discord, slack or mattermost
     */
    public static function reason(string $url, string $type = 'webhook'): ?string
    {
        try {
            self::options($url, $type);
            return null;
        } catch (\InvalidArgumentException $e) {
            return $e->getMessage();
        }
    }

    /**
     * Request options for calling the address: the host is tied to the addresses that were
     * checked, so that it cannot resolve to another one between the check and the request.
     *
     * @param string $type Channel type: webhook, discord, slack or mattermost
     * @throws \InvalidArgumentException When the address may not be called. The message is for the user and does not repeat the address.
     */
    public static function options(string $url, string $type = 'webhook'): array
    {
        $url = trim($url);
        $parts = filter_var($url, FILTER_VALIDATE_URL) ? parse_url($url) : false;
        $scheme = strtolower($parts['scheme'] ?? '');
        $host = rtrim(strtolower(trim($parts['host'] ?? '', '[]')), '.');
        $path = $parts['path'] ?? '';

        if (!$parts || $host === '' || !in_array($scheme, ['http', 'https'], true)) {
            throw new \InvalidArgumentException('Webhook URL must be a valid http:// or https:// address');
        }

        // Discord and Slack have fixed hosts. The host is compared, not the whole address:
        // "discord.com/api/webhooks/" can be written into the query string of any URL.
        if ($type === 'discord') {
            if ($scheme !== 'https' || !in_array($host, self::DISCORD_HOSTS, true) || !preg_match('~^/api/(v\d+/)?webhooks/~', $path)) {
                throw new \InvalidArgumentException('Discord webhook URL must start with https://discord.com/api/webhooks/');
            }
            return [];
        }
        if ($type === 'slack') {
            if ($scheme !== 'https' || !in_array($host, self::SLACK_HOSTS, true) || !str_starts_with($path, '/services/')) {
                throw new \InvalidArgumentException('Slack webhook URL must start with https://hooks.slack.com/services/');
            }
            return [];
        }
        if ($type === 'mattermost' && !str_contains($path, '/hooks/')) {
            throw new \InvalidArgumentException('Mattermost webhook URL must contain /hooks/');
        }

        if (filter_var($host, FILTER_VALIDATE_IP)) {
            self::checkIp($host);
            return [];
        }

        // "2130706433", "0x7f.1" and "127.1" are not names: the HTTP client reads them as 127.0.0.1
        if (preg_match('~(^|\.)(0x[0-9a-f]*|\d+)$~', $host)) {
            throw new \InvalidArgumentException('Webhook URL has an invalid host');
        }

        $ips = self::resolve($host);
        if (!$ips) {
            throw new \InvalidArgumentException('Webhook host could not be resolved');
        }
        foreach ($ips as $ip) {
            self::checkIp($ip);
        }

        if (!defined('CURLOPT_RESOLVE')) {
            return [];
        }
        // Several addresses in one entry need libcurl 7.59
        $curl = function_exists('curl_version') ? curl_version() : [];
        if (($curl['version_number'] ?? 0) < 0x073B00) {
            $ips = [$ips[0]];
        }
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);

        return ['curl' => [CURLOPT_RESOLVE => [$host . ':' . $port . ':' . implode(',', $ips)]]];
    }

    /**
     * Whether private and loopback addresses may be called (WEBHOOK_ALLOW_PRIVATE in .env)
     */
    public static function privateAllowed(): bool
    {
        return filter_var($_ENV['WEBHOOK_ALLOW_PRIVATE'] ?? '', FILTER_VALIDATE_BOOLEAN);
    }

    /**
     * @throws \InvalidArgumentException When the IP address may not be called
     */
    private static function checkIp(string $ip): void
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            throw new \InvalidArgumentException('Webhook URL has an invalid host');
        }

        // An IPv4 address written as IPv6 (::ffff:127.0.0.1, or behind NAT64) is judged as IPv4
        if (strlen($bin) === 16) {
            foreach (["\0\0\0\0\0\0\0\0\0\0\xff\xff", "\x00\x64\xff\x9b\0\0\0\0\0\0\0\0"] as $prefix) {
                if (str_starts_with($bin, $prefix)) {
                    $bin = substr($bin, 12);
                    break;
                }
            }
        }

        foreach (self::REFUSED as $range) {
            if (self::inRange($bin, $range)) {
                throw new \InvalidArgumentException('Webhook URL points to an address that cannot be used');
            }
        }
        if (self::privateAllowed()) {
            return;
        }
        foreach (self::PRIVATE as $range) {
            if (self::inRange($bin, $range)) {
                throw new \InvalidArgumentException(
                    'Webhook URL points to a private or local address. An administrator can allow this with WEBHOOK_ALLOW_PRIVATE=true in .env'
                );
            }
        }
    }

    /**
     * @param string $bin Packed address (inet_pton)
     * @param string $range CIDR range
     */
    private static function inRange(string $bin, string $range): bool
    {
        [$net, $bits] = explode('/', $range);
        $net = inet_pton($net);
        if (strlen($net) !== strlen($bin)) {
            return false;
        }
        $bits = (int)$bits;
        $bytes = intdiv($bits, 8);
        if ($bytes > 0 && substr($bin, 0, $bytes) !== substr($net, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = 0xFF << (8 - $rest) & 0xFF;

        return (ord($bin[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
    }

    /**
     * Every address the host name points to
     *
     * @return string[]
     */
    private static function resolve(string $host): array
    {
        $ips = [];
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        foreach (is_array($records) ? $records : [] as $record) {
            $ip = $record['ip'] ?? $record['ipv6'] ?? null;
            if (is_string($ip) && $ip !== '') {
                $ips[] = $ip;
            }
        }
        if (!$ips) {
            // Names from the hosts file, such as localhost, are not in DNS
            $ips = @gethostbynamel($host) ?: [];
        }

        return array_values(array_unique($ips));
    }
}
