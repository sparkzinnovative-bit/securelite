"""Categorise wordpress_security_reviews.csv into complaint themes.

Usage: python3 docs/review-analysis/categorise.py [--sample THEME N]

Method: each review's title + text is lower-cased and matched against the
keyword rules below. A review can count in more than one theme; reviews that
match none are "other". Rules were checked by reading samples of the matches
(see README.md in this folder). Re-run after changing a rule and update the
README with the new counts.
"""
import csv, re, sys, random, collections, os

HERE = os.path.dirname(os.path.abspath(__file__))
CSV = os.path.join(HERE, '..', '..', 'wordpress_security_reviews.csv')

THEMES = [
    ('paywall', 'Paywalls, upsells, licence keys or nags',
     r"\b(premium|pro version|go pro|upgrade to|upsell|up-sell|nag\w*|paywall|licen[cs]e key|subscription|pay(ing)? for|paid version|money grab|cash grab|advert\w*|\bads\b|renew\w*|refund)\b"),
    ('broke', 'Broke the site (errors, white screen, site down)',
     r"white screen|wsod|\b50[023]\b|internal server error|fatal error|critical error|there has been a critical|\bcrash\w*|broke (my|the|our)|broken (my|the|our) (site|website)|(site|website) (went|is|was) down|took (my|the|our) (site|website) down|brought (my|the|our) (site|website) down|killed (my|the|our) (site|website)|site (stopped|no longer) work"),
    ('lockout', 'Locked the owner out of their own site',
     r"lock(ed)? (me|us|myself|ourselves|the admin|my admin|everyone) out|locked out|lockout|lock-out|(can ?not|can't|cannot|couldn't|could not|unable to) (log ?in|login|sign ?in|access (my|the|our) (site|admin|dashboard|wp-admin|website))|blocked (me|myself|us|my own ip|my ip|the admin)|banned (me|my own|my ip)"),
    ('slow', 'Slowed the site down',
     r"\bslow\w*|performance|resource hog|heavy|bloat\w*|cpu|memory (usage|limit)|load time|server load"),
    ('legit_blocked', 'Blocked real visitors, customers or services',
     r"false positive|blocked (my )?(customers?|visitors?|users?|clients?|google|bing|legit\w*)|legitimate (users?|visitors?|traffic|requests?)|real (users?|visitors?|customers?)"),
    ('emails', 'Too many emails or notifications',
     r"(too many|so many|tons of|lots of|hundreds of|flood\w* (of|with)|constant\w*|endless) (e-?mails?|notifications?|alerts?)|e-?mail (spam|flood)|flood\w* (your|my|the) inbox|inbox (is |was |gets )?(flooded|spammed|full)|spam\w* (me|my inbox)"),
    ('leftovers', 'Left things behind after removal',
     r"(after|even after|upon) (uninstall\w*|deactivat\w*|delet\w*|remov\w*)|left (behind|over|files|tables)|leftover|can'?t (uninstall|remove|delete)|(won't|wouldn't|will not) (uninstall|remove|delete|deactivate)"),
    ('account', 'Required an account, connection or sent data off the site',
     r"wordpress\.com (account|connection)|connect (to|with) wordpress\.com|requires? (an )?account|(create|register) an account|privacy|send\w* (my |your )?data|telemetry|phon\w* home"),
    ('missed_attack', 'Did not stop an attack (site still hacked)',
     r"(got|get|was|were|been|still|being) hack\w*|did ?n[o']t (stop|detect|catch|protect|prevent)|didn't (stop|detect|catch|protect|prevent)|failed to (detect|stop|protect|prevent)|(still|got) infected|malware (still|got|was)|useless against"),
    ('support', 'Poor or no support',
     r"\bsupport\b.*\b(no|never|poor|terrible|bad|slow|ignored?|unhelpful|useless|non-?existent)\b|\b(no|never|poor|terrible|bad|slow|unhelpful|useless) (support|response|reply)|never (replied|responded|answered)|no (reply|response|answer)"),
    ('conflicts', 'Conflicts with other plugins, caching or Cloudflare',
     r"conflict\w*|incompatib\w*|not compatible|cloudflare|\bcache\b|caching|woocommerce|elementor"),
]

def load():
    with open(CSV, encoding='utf-8', errors='replace') as f:
        return list(csv.DictReader(f))

def classify(rows):
    hits = collections.defaultdict(list)
    for i, r in enumerate(rows):
        t = (r['title'] + ' ' + r['review_text']).lower()
        matched = False
        for key, _, rx in THEMES:
            if re.search(rx, t):
                hits[key].append(i); matched = True
        if not matched:
            hits['other'].append(i)
    return hits

def main():
    rows = load(); hits = classify(rows); n = len(rows)
    if len(sys.argv) == 4 and sys.argv[1] == '--sample':
        key, k = sys.argv[2], int(sys.argv[3]); random.seed(7)
        for i in random.sample(hits[key], min(k, len(hits[key]))):
            r = rows[i]; print(f"--- #{i} [{r['plugin_slug']} {r['rating']}*] {r['title']}\n{r['review_text'][:500]}\n")
        return
    print(f"{n} reviews ({collections.Counter(r['rating'] for r in rows)})")
    for key, label, _ in THEMES + [('other', 'Matched no theme', '')]:
        c = len(hits[key]); print(f"{key:14} {c:4}  {100*c/n:5.1f}%  {label}")

if __name__ == '__main__':
    main()
