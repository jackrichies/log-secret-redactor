// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// Reads the one case file in /input/<id>.in and writes /output/<id>.out,
// byte-for-byte outside the three replacements, applied in the brief's
// order: keys, then emails, then cards.
//
// The file is handled as a latin1 string, so each character is one input
// byte. Every character the three patterns name is ASCII, and bytes of a
// multi-byte UTF-8 character are all >= 128: never a word character, never
// part of a match, and written back unchanged. That skips UTF-8 decoding
// and encoding of the whole log.
//
// Keys and cards use the brief's regular expressions (rewritten only into
// equivalent forms: mfk|[sp]k for the prefixes, the card's four groups
// unrolled). The email pattern is the expensive one as a regex -- its
// local-part class matches most of a log, so the engine tries it almost
// everywhere -- so emails are found from the '@' signs instead, with the
// same leftmost-match semantics:
//
//   * A match using a given '@' must start inside the run of local-part
//     characters ending just before it, and the domain part does not
//     depend on where in that run it starts, so the leftmost match for
//     that '@' starts at the run's start (or where the previous match
//     ended, if that is later).
//   * After the '@', the domain class [A-Za-z0-9.-] is greedy and gives
//     characters back until a dot plus at least two letters can end the
//     match: that is the rightmost dot in the domain run that has two or
//     more letters after it, with at least one domain character before
//     the dot, and the match ends after the full letter run.
//   * If an '@' yields no match, no match starting at or before it can
//     use a later '@' either (the local part cannot cross an '@'), so
//     scanning resumes at the next '@'. After a match, scanning resumes
//     right after it, exactly like a global regex replace.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character classes for the email scan, indexed by latin1 code:
// L = local part [A-Za-z0-9._%+-], D = domain [A-Za-z0-9.-], T = letter.
const L = new Uint8Array(256);
const D = new Uint8Array(256);
const T = new Uint8Array(256);
L.fill(1, 48, 58); L.fill(1, 65, 91); L.fill(1, 97, 123);
D.fill(1, 48, 58); D.fill(1, 65, 91); D.fill(1, 97, 123);
T.fill(1, 65, 91); T.fill(1, 97, 123);
L[46] = 1; L[45] = 1; L[95] = 1; L[37] = 1; L[43] = 1;
D[46] = 1; D[45] = 1;

function maskEmails(t) {
  let a = t.indexOf('@');
  if (a < 0) return t;
  const n = t.length;
  const parts = [];
  let p = 0; // resume position: everything before p is already emitted
  while (a >= 0) {
    let e = -1; // match end, if this '@' produces a match
    if (a > p && L[t.charCodeAt(a - 1)]) {
      let r = a + 1;
      while (r < n && D[t.charCodeAt(r)]) r++;
      // A domain needs at least one character, a dot and two letters.
      for (let d = r - a >= 5 ? r - 1 : a + 1; d >= a + 2; d--) {
        if (t.charCodeAt(d) === 46) { // '.'
          let j = d + 1;
          while (j < r && T[t.charCodeAt(j)]) j++;
          if (j - d >= 3) { e = j; break; }
        }
      }
    }
    if (e > 0) {
      let s = a;
      while (s > p && L[t.charCodeAt(s - 1)]) s--;
      parts.push(t.slice(p, s), '[EMAIL]');
      p = e;
      a = t.indexOf('@', p);
    } else {
      a = t.indexOf('@', a + 1);
    }
  }
  if (parts.length === 0) return t;
  parts.push(t.slice(p));
  return parts.join('');
}

const name = readdirSync('/input')[0];
let t = readFileSync('/input/' + name, 'latin1');
if (t.indexOf('_') >= 0) {
  t = t.replace(/(?:mfk|[sp]k)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
}
t = maskEmails(t);
t = t.replace(/\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b/g, '[CARD]');
writeFileSync('/output/' + (name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out'), t, 'latin1');
