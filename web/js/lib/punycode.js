// Domain names: international ones (xn--e1afmkfd.xn--p1ai → пример.рф) and
// those that people paste

// decode turns the part after "xn--" into readable text (RFC 3492). It returns
// null for texts that are not valid.
function decode(text) {
  const cut = text.lastIndexOf('-');
  const out = cut > 0 ? [...text.slice(0, cut)] : [];
  let [code, i, bias, pos] = [128, 0, 72, cut > 0 ? cut + 1 : 0];
  while (pos < text.length) {
    const before = i;
    for (let k = 36, weight = 1; ; k += 36) {
      const c = text.charCodeAt(pos++);
      const digit = c >= 97 && c <= 122 ? c - 97 : c >= 48 && c <= 57 ? c - 22 : -1;
      if (digit < 0) return null;
      i += digit * weight;
      const threshold = Math.min(26, Math.max(1, k - bias));
      if (digit < threshold) break;
      weight *= 36 - threshold;
    }
    const length = out.length + 1;
    let delta = Math.floor((i - before) / (before ? 2 : 700));
    delta += Math.floor(delta / length);
    let k = 0;
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    code += Math.floor(i / length);
    i %= length;
    if (code > 0x10ffff) return null;
    out.splice(i++, 0, String.fromCodePoint(code));
  }
  return out.join('');
}

// cleanDomain finds the name in the address of a page:
// https://example.com:8080/page → example.com
export const cleanDomain = (text) => text.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/[/?#].*$/, '').replace(/^.*@/, '')
  .replace(/^\[(.+)\](:\d*)?$/, '$1').replace(/^([^:]+):\d*$/, '$1');

// readable shows a domain name the way people write it. Letters of other
// alphabets below endings like .com are mostly used to imitate a known site, so
// those names stay as they are unless the user typed them (own).
export function readable(name, own = false) {
  if (!name?.includes('xn--')) return name;
  const labels = name.split('.');
  if (!own && !labels.at(-1).startsWith('xn--')) return name;
  return labels.map((label) => {
    const text = label.startsWith('xn--') ? decode(label.slice(4)) : null;
    return text && /^[\p{L}\p{M}\p{N}-]+$/u.test(text) ? text : label;
  }).join('.');
}
