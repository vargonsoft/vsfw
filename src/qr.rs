//! A small QR code encoder (ISO/IEC 18004): byte mode, error correction level
//! M, versions 1 to 10 (up to 213 bytes). Enough for an otpauth URI; drawn as SVG.

const TOTAL: [usize; 11] = [0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346];
const ECC_PER_BLOCK: [usize; 11] = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
const BLOCKS: [usize; 11] = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5];

pub struct Qr {
    pub size: usize,
    dark: Vec<bool>,
    func: Vec<bool>,
}

fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u32 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11d);
        z ^= ((u32::from(y) >> i) & 1) * u32::from(x);
    }
    z as u8
}

fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut r = vec![0u8; degree];
    r[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            r[j] = gf_mul(r[j], root);
            if j + 1 < degree {
                r[j] ^= r[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    r
}

fn rs_remainder(data: &[u8], div: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; div.len()];
    for &b in data {
        let f = b ^ r.remove(0);
        r.push(0);
        for (x, &y) in r.iter_mut().zip(div) {
            *x ^= gf_mul(y, f);
        }
    }
    r
}

fn bit(x: u32, i: u32) -> bool {
    (x >> i) & 1 != 0
}

fn align_positions(ver: usize) -> Vec<usize> {
    match ver {
        1 => vec![],
        2..=6 => vec![6, 4 * ver + 10],
        _ => {
            let last = 4 * ver + 10;
            let step = (last - 6) / 2;
            // Versions 7-10: three positions, the middle one even.
            let mid = (6 + step) + (6 + step) % 2;
            vec![6, mid.min(last - step), last]
        }
    }
}

impl Qr {
    pub fn encode(data: &[u8]) -> Option<Qr> {
        let ver = (1..=10).find(|&v| {
            let cap = (TOTAL[v] - ECC_PER_BLOCK[v] * BLOCKS[v]) * 8;
            4 + if v < 10 { 8 } else { 16 } + data.len() * 8 <= cap
        })?;
        let cap = (TOTAL[ver] - ECC_PER_BLOCK[ver] * BLOCKS[ver]) * 8;
        let mut bits: Vec<bool> = vec![];
        let mut put = |v: u32, n: u32| (0..n).rev().for_each(|i| bits.push(bit(v, i)));
        put(0b0100, 4);
        put(data.len() as u32, if ver < 10 { 8 } else { 16 });
        for &b in data {
            put(u32::from(b), 8);
        }
        let term = (cap - bits.len()).min(4);
        bits.extend(std::iter::repeat_n(false, term));
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut words: Vec<u8> = bits.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | u8::from(b))).collect();
        for pad in [0xec, 0x11].into_iter().cycle() {
            if words.len() * 8 >= cap {
                break;
            }
            words.push(pad);
        }
        let all = Self::add_ecc(ver, &words);
        let size = ver * 4 + 17;
        let mut q = Qr { size, dark: vec![false; size * size], func: vec![false; size * size] };
        q.function_patterns(ver);
        q.place(&all);
        // The mask with the lowest penalty, as the standard asks.
        let mask = (0..8)
            .min_by_key(|&m| {
                q.apply_mask(m);
                q.format_bits(m);
                let p = q.penalty();
                q.apply_mask(m);
                p
            })
            .unwrap_or(0);
        q.apply_mask(mask);
        q.format_bits(mask);
        Some(q)
    }

    fn add_ecc(ver: usize, data: &[u8]) -> Vec<u8> {
        let (nblocks, ecc_len, raw) = (BLOCKS[ver], ECC_PER_BLOCK[ver], TOTAL[ver]);
        let short = nblocks - raw % nblocks;
        let short_len = raw / nblocks;
        let div = rs_divisor(ecc_len);
        let mut blocks = vec![];
        let mut k = 0;
        for i in 0..nblocks {
            let n = short_len - ecc_len + usize::from(i >= short);
            let mut b = data[k..k + n].to_vec();
            k += n;
            let ecc = rs_remainder(&b, &div);
            if i < short {
                b.push(0);
            }
            b.extend(ecc);
            blocks.push(b);
        }
        let mut out = vec![];
        for i in 0..blocks[0].len() {
            for (j, b) in blocks.iter().enumerate() {
                if i != short_len - ecc_len || j >= short {
                    out.push(b[i]);
                }
            }
        }
        out
    }

    fn set_func(&mut self, x: usize, y: usize, dark: bool) {
        self.dark[y * self.size + x] = dark;
        self.func[y * self.size + x] = true;
    }

    fn function_patterns(&mut self, ver: usize) {
        let n = self.size;
        for i in 0..n {
            self.set_func(6, i, i % 2 == 0);
            self.set_func(i, 6, i % 2 == 0);
        }
        for (cx, cy) in [(3, 3), (n - 4, 3), (3, n - 4)] {
            for dy in -4i32..=4 {
                for dx in -4i32..=4 {
                    let (x, y) = (cx as i32 + dx, cy as i32 + dy);
                    if (0..n as i32).contains(&x) && (0..n as i32).contains(&y) {
                        let d = dx.abs().max(dy.abs());
                        self.set_func(x as usize, y as usize, d != 2 && d != 4);
                    }
                }
            }
        }
        let pos = align_positions(ver);
        let last = pos.len().saturating_sub(1);
        for (i, &px) in pos.iter().enumerate() {
            for (j, &py) in pos.iter().enumerate() {
                if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
                    continue;
                }
                for dy in -2i32..=2 {
                    for dx in -2i32..=2 {
                        self.set_func((px as i32 + dx) as usize, (py as i32 + dy) as usize, dx.abs().max(dy.abs()) != 1);
                    }
                }
            }
        }
        self.format_bits(0);
        if ver >= 7 {
            let mut rem = ver as u32;
            for _ in 0..12 {
                rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
            }
            let bits = ((ver as u32) << 12) | rem;
            for i in 0..18 {
                let (a, b) = (n - 11 + i as usize % 3, i as usize / 3);
                self.set_func(a, b, bit(bits, i));
                self.set_func(b, a, bit(bits, i));
            }
        }
    }

    fn format_bits(&mut self, mask: u32) {
        // Level M is 00.
        let data = mask;
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = ((data << 10) | rem) ^ 0x5412;
        let n = self.size;
        for i in 0..6 {
            self.set_func(8, i as usize, bit(bits, i));
        }
        self.set_func(8, 7, bit(bits, 6));
        self.set_func(8, 8, bit(bits, 7));
        self.set_func(7, 8, bit(bits, 8));
        for i in 9..15 {
            self.set_func(14 - i as usize, 8, bit(bits, i));
        }
        for i in 0..8 {
            self.set_func(n - 1 - i as usize, 8, bit(bits, i));
        }
        for i in 8..15 {
            self.set_func(8, n - 15 + i as usize, bit(bits, i));
        }
        self.set_func(8, n - 8, true);
    }

    fn place(&mut self, words: &[u8]) {
        let n = self.size as i32;
        let mut i = 0usize;
        let mut right = n - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for vert in 0..n {
                for j in 0..2 {
                    let x = (right - j) as usize;
                    let up = (right + 1) & 2 == 0;
                    let y = if up { n - 1 - vert } else { vert } as usize;
                    if !self.func[y * self.size + x] && i < words.len() * 8 {
                        self.dark[y * self.size + x] = (words[i >> 3] >> (7 - (i & 7))) & 1 != 0;
                        i += 1;
                    }
                }
            }
            right -= 2;
        }
    }

    fn apply_mask(&mut self, m: u32) {
        for y in 0..self.size {
            for x in 0..self.size {
                let inv = match m {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if inv && !self.func[y * self.size + x] {
                    self.dark[y * self.size + x] ^= true;
                }
            }
        }
    }

    pub fn get(&self, x: usize, y: usize) -> bool {
        self.dark[y * self.size + x]
    }

    fn penalty(&self) -> u32 {
        let n = self.size;
        let mut p = 0;
        let finder = [true, false, true, true, true, false, true];
        for horiz in [true, false] {
            for a in 0..n {
                let at = |b: usize| if horiz { self.get(b, a) } else { self.get(a, b) };
                let mut run = 1;
                for b in 1..=n {
                    if b < n && at(b) == at(b - 1) {
                        run += 1;
                    } else {
                        if run >= 5 {
                            p += 3 + (run - 5);
                        }
                        run = 1;
                    }
                }
                // 1:1:3:1:1 finder-like patterns with 4 light modules on one side.
                for b in 0..n.saturating_sub(6) {
                    if (0..7).all(|k| at(b + k) == finder[k]) {
                        let before = b >= 4 && (b - 4..b).all(|k| !at(k));
                        let after = b + 11 <= n && (b + 7..b + 11).all(|k| !at(k));
                        if before || after {
                            p += 40;
                        }
                    }
                }
            }
        }
        for y in 0..n - 1 {
            for x in 0..n - 1 {
                let c = self.get(x, y);
                if c == self.get(x + 1, y) && c == self.get(x, y + 1) && c == self.get(x + 1, y + 1) {
                    p += 3;
                }
            }
        }
        let dark = self.dark.iter().filter(|&&d| d).count() as u32;
        let total = (n * n) as u32;
        p += ((dark * 20).abs_diff(total * 10)).div_ceil(total).saturating_sub(1) * 10;
        p as u32
    }

    /// Dark modules on white with a 4-module quiet zone, scaled by the page.
    pub fn svg(&self) -> String {
        let n = self.size + 8;
        let mut d = String::new();
        for y in 0..self.size {
            for x in 0..self.size {
                if self.get(x, y) {
                    d.push_str(&format!("M{} {}h1v1h-1z", x + 4, y + 4));
                }
            }
        }
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {n} {n}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\"><rect width=\"{n}\" height=\"{n}\" fill=\"#fff\"/><path d=\"{d}\" fill=\"#000\"/></svg>"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_patterns() {
        let q = Qr::encode(b"otpauth://totp/vsfw:admin%40fw?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=vsfw").unwrap();
        assert_eq!(q.size, 37, "82 bytes: version 5");
        // Finder pattern corners and the always-dark module.
        assert!(q.get(0, 0) && q.get(6, 6) && !q.get(7, 7) && q.get(8, q.size - 8));
        assert!(Qr::encode(&[b'a'; 213]).is_some() && Qr::encode(&[b'a'; 214]).is_none());
        assert_eq!(align_positions(7), vec![6, 22, 38]);
        assert_eq!(align_positions(8), vec![6, 24, 42]);
        assert_eq!(align_positions(10), vec![6, 28, 50]);
    }

    /// Writes PBM images to $QR_OUT for checking with a decoder (zbarimg).
    #[test]
    #[ignore]
    fn write_pbm() {
        let dir = std::env::var("QR_OUT").unwrap();
        for (i, text) in ["Hello", "otpauth://totp/vsfw:devtest%40fwdev?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=vsfw&algorithm=SHA1&digits=6&period=30", &"0123456789abcdef".repeat(13)].iter().enumerate() {
            let q = Qr::encode(text.as_bytes()).unwrap();
            let scale = 8;
            let n = (q.size + 8) * scale;
            let mut s = format!("P1\n{n} {n}\n");
            for py in 0..n {
                for px in 0..n {
                    let (x, y) = ((px / scale) as isize - 4, (py / scale) as isize - 4);
                    let dark = x >= 0 && y >= 0 && (x as usize) < q.size && (y as usize) < q.size && q.get(x as usize, y as usize);
                    s.push_str(if dark { "1 " } else { "0 " });
                }
                s.push('\n');
            }
            std::fs::write(format!("{dir}/qr{i}.pbm"), s).unwrap();
        }
    }
}
