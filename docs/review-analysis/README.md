# Why people leave WordPress security plugins: review analysis

Source: `wordpress_security_reviews.csv` in the repository root, scraped from
WordPress.org on 8 Sep 2026.

## The dataset

- **1,080 one-to-three-star reviews** of five popular WordPress plugins with
  security features: 822 one-star, 132 two-star, 126 three-star.
- By plugin: Jetpack 551, Solid Security (better-wp-security) 199,
  Wordfence 149, All-In-One Security 104, Sucuri 77.
- Jetpack is a multi-purpose plugin with security features, and it makes up
  just over half of the reviews. Public wording should say "five popular
  WordPress security plugins" or "plugins with security features", never
  "1,080 reviews of security plugins only" without that context.
- Results are only ever published in aggregate, never per plugin.

## Method

`categorise.py` matches each review's title and text against one keyword rule
per complaint theme. A review can count in more than one theme. Run it with:

    python3 docs/review-analysis/categorise.py
    python3 docs/review-analysis/categorise.py --sample lockout 10

The rules were checked by reading random samples of the matches (24 Oct 2026):

| Theme | Sample read | Correct |
|---|---|---|
| Paywalls, upsells, licence keys or nags | 10 | about 9 |
| Slowed the site down | 10 | about 8 |
| Locked the owner out | 8 | about 6 |
| Broke the site | 8 | about 5 |
| Did not stop an attack | 8 | about 6 |

Keyword rules also miss some reviews that make a point in other words, so the
counts are approximate in both directions. **Publish rounded figures** ("about
1 in 6"), not decimals.

## Results (24 Oct 2026)

| Theme | Reviews | Share |
|---|---|---|
| Paywalls, upsells, licence keys or nags | 197 | 18.2% |
| Slowed the site down | 175 | 16.2% |
| Broke the site (errors, white screen, site down) | 113 | 10.5% |
| Poor or no support | 78 | 7.2% |
| Conflicts with other plugins, caching or Cloudflare | 73 | 6.8% |
| Locked the owner out of their own site | 65 | 6.0% |
| Did not stop an attack (site still hacked) | 20 | 1.9% |
| Left things behind after removal | 19 | 1.8% |
| Required an account or connection, or sent data off the site | 19 | 1.8% |
| Blocked real visitors, customers or services | 7 | 0.6% |
| Too many emails or notifications | 7 | 0.6% |
| Matched no theme | 497 | 46.0% |

## What can be said publicly

- About **1 in 50** reviews (roughly 2%) says the plugin failed to stop an
  attack.
- The most common complaints are about the plugin itself: paywalls and
  upgrade nags (about 1 in 5), slowing the site down (about 1 in 6), breaking
  the site (about 1 in 10) and locking the owner out (about 1 in 17).

## Superseded figures

Earlier posts used 3.4% (missed attack), 15.7% (paywalls), 12.7% (lockouts)
and 11.3% (site down) from a teardown whose method is not in this repository.
Those figures cannot be reproduced from this data, so use the table above.
The SecureLite case study on pixelgravitas.com used a different cut: 529
reviews of the four dedicated security plugins, with Jetpack excluded.
