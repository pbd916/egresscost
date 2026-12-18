# Rate tables

`prices.toml` holds published list prices with a `retrieved` date and a source
URL per provider.

## Why these are not refreshed automatically

Cloud IP-range files have stable JSON endpoints, so `cargo xtask fetch-data`
refreshes them without supervision. Prices do not: they live on marketing pages
whose markup changes, and AWS's Price List API needs credentials this tool
deliberately does not ask for.

Scraping a pricing page unattended is how a tool starts quietly reporting wrong
money. Instead, CI fails when `retrieved` is more than 90 days old, and the
refresh is a reviewed pull request.

## Using your own rates

List prices are almost never what a company with any volume pays. Copy this
file, edit the numbers, and pass `--prices /path/to/yours`. The `source` field
is free text: point it at your own agreement so a figure on screen stays
traceable. A rate is a decimal string of zero or more: a TOML float or a
negative rate is refused when the file loads.

## Volume tiering

Absent on purpose. Egress tiers are billed against a fleet-wide monthly total
that a single host cannot see, so egresscost prices at the first paid tier and
says so in the header. If you are past the first tier, your real cost is lower
than what is shown, never higher.
