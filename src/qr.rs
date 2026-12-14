// Minimal QR Code encoder (byte mode, error-correction level M,
// versions 1..=20), written from scratch with zero external crates.
// Enough for a typical backhaul:// link (<= 666 bytes). Rendering is
// terminal half-blocks with a 4-module quiet zone.
//
// Algorithm follows ISO/IEC 18004: GF(256) Reed-Solomon, block
// interleaving, mask evaluation with the four penalty rules,
// format/version BCH information.

const EC_TABLE_M: [(usize, usize, usize, usize, usize); 20] = [
    // (ec codewords per block, group1 blocks, group1 data cw,
    //  group2 blocks, group2 data cw) for versions 1..=20, level M
    (10, 1, 16, 0, 0),
    (16, 1, 28, 0, 0),
    (26, 1, 44, 0, 0),
    (18, 2, 32, 0, 0),
    (24, 2, 43, 0, 0),
    (16, 4, 27, 0, 0),
    (18, 4, 31, 0, 0),
    (22, 2, 38, 2, 39),
    (22, 3, 36, 2, 37),
    (26, 4, 43, 1, 44),
    (30, 1, 50, 4, 51),
    (22, 6, 36, 2, 37),
    (22, 8, 37, 1, 38),
    (24, 4, 40, 5, 41),
    (24, 5, 41, 5, 42),
    (28, 7, 45, 3, 46),
    (28, 10, 46, 1, 47),
    (26, 9, 43, 4, 44),
    (26, 3, 44, 11, 45),
    (26, 3, 41, 13, 42),
];
const REMAINDER_BITS: [usize; 20] = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 3, 3, 3, 3, 3, 3, 3];

fn alignment_centers(version: usize) -> &'static [usize] {
    match version {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        11 => &[6, 30, 54],
        12 => &[6, 32, 58],
        13 => &[6, 34, 62],
        14 => &[6, 26, 46, 66],
        15 => &[6, 26, 48, 70],
        16 => &[6, 26, 50, 74],
        17 => &[6, 30, 54, 78],
        18 => &[6, 30, 56, 82],
        19 => &[6, 30, 58, 86],
        _ => &[6, 34, 62, 90],
    }
}

fn data_capacity_cw(version: usize) -> usize {
    let (_, g1b, g1d, g2b, g2d) = EC_TABLE_M[version - 1];
    g1b * g1d + g2b * g2d
}

// ------------------------------------------------------------ GF(256)
fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 { x ^= 0x11d; }
    }
    for i in 255..512 { exp[i] = exp[i - 255]; }
    (exp, log)
}
fn gf_mul(a: u8, b: u8, exp: &[u8; 512], log: &[u8; 256]) -> u8 {
    if a == 0 || b == 0 { 0 } else { exp[log[a as usize] as usize + log[b as usize] as usize] }
}
fn rs_generator(degree: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    // coefficients of prod_{i=0}^{degree-1} (x - alpha^i), highest first
    let mut poly = vec![1u8];
    for i in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (j, &c) in poly.iter().enumerate() {
            next[j] ^= c;
            next[j + 1] ^= gf_mul(c, exp[i], exp, log);
        }
        poly = next;
    }
    poly
}
fn rs_ec(data: &[u8], ec_len: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    let gen = rs_generator(ec_len, exp, log);
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.remove(0);
        rem.push(0);
        if factor != 0 {
            for i in 0..ec_len {
                rem[i] ^= gf_mul(gen[i + 1], factor, exp, log);
            }
        }
    }
    rem
}

// ------------------------------------------------------------ bit stream
struct Bits(Vec<bool>);
impl Bits {
    fn push(&mut self, val: u32, len: usize) {
        for i in (0..len).rev() { self.0.push((val >> i) & 1 == 1); }
    }
}

fn encode_data_codewords(data: &[u8], version: usize) -> Option<Vec<u8>> {
    let cap_bits = data_capacity_cw(version) * 8;
    let count_bits = if version <= 9 { 8 } else { 16 };
    if 4 + count_bits + data.len() * 8 > cap_bits { return None; }
    let mut bits = Bits(Vec::new());
    bits.push(0b0100, 4); // byte mode
    bits.push(data.len() as u32, count_bits);
    for &b in data { bits.push(b as u32, 8); }
    let terminator = (cap_bits - bits.0.len()).min(4);
    bits.push(0, terminator);
    while bits.0.len() % 8 != 0 { bits.0.push(false); }
    let pads = [0xecu8, 0x11u8];
    let mut pi = 0;
    while bits.0.len() < cap_bits {
        bits.push(pads[pi % 2] as u32, 8);
        pi += 1;
    }
    let mut out = Vec::with_capacity(cap_bits / 8);
    for chunk in bits.0.chunks(8) {
        let mut v = 0u8;
        for &bit in chunk { v = (v << 1) | bit as u8; }
        out.push(v);
    }
    Some(out)
}

fn final_message(data: &[u8], version: usize) -> Vec<u8> {
    let (ec_len, g1b, g1d, g2b, g2d) = EC_TABLE_M[version - 1];
    let (exp, log) = gf_tables();
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut ecs: Vec<Vec<u8>> = Vec::new();
    let mut pos = 0;
    for (count, size) in [(g1b, g1d), (g2b, g2d)] {
        for _ in 0..count {
            let block = data[pos..pos + size].to_vec();
            pos += size;
            ecs.push(rs_ec(&block, ec_len, &exp, &log));
            blocks.push(block);
        }
    }
    let mut out = Vec::new();
    let max_data = blocks.iter().map(|b| b.len()).max().unwrap_or(0);
    for i in 0..max_data {
        for b in &blocks {
            if i < b.len() { out.push(b[i]); }
        }
    }
    for i in 0..ec_len {
        for e in &ecs { out.push(e[i]); }
    }
    out
}

// ------------------------------------------------------------ matrix
#[derive(Clone)]
struct Matrix {
    size: usize,
    modules: Vec<Vec<Option<bool>>>, // [y][x], true = dark
}
impl Matrix {
    fn new(version: usize) -> Matrix {
        let size = version * 4 + 17;
        Matrix { size, modules: vec![vec![None; size]; size] }
    }
    fn set(&mut self, x: i32, y: i32, dark: bool) {
        if x >= 0 && y >= 0 && (x as usize) < self.size && (y as usize) < self.size {
            self.modules[y as usize][x as usize] = Some(dark);
        }
    }
    fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y][x].unwrap_or(false)
    }
}

fn draw_function_patterns(m: &mut Matrix, version: usize) {
    let size = m.size as i32;
    // timing
    for i in 0..size {
        let dark = i % 2 == 0;
        m.set(i, 6, dark);
        m.set(6, i, dark);
    }
    // finder patterns + separators
    for &(cx, cy) in &[(3, 3), (size - 4, 3), (3, size - 4)] {
        for dy in -4..=4i32 {
            for dx in -4..=4i32 {
                let dist = dx.abs().max(dy.abs());
                m.set(cx + dx, cy + dy, dist != 2 && dist != 4);
            }
        }
    }
    // alignment patterns
    let centers = alignment_centers(version);
    for &cy in centers {
        for &cx in centers {
            // skip overlapping finder patterns
            let near_corner = (cx <= 8 && cy <= 8)
                || (cx >= m.size - 9 && cy <= 8)
                || (cx <= 8 && cy >= m.size - 9);
            if near_corner { continue; }
            for dy in -2..=2i32 {
                for dx in -2..=2i32 {
                    m.set(cx as i32 + dx, cy as i32 + dy, dx.abs().max(dy.abs()) != 1);
                }
            }
        }
    }
    // reserve format info areas (filled later) + dark module
    draw_format(m, 0);
    if version >= 7 {
        draw_version(m, version);
    }
}

fn format_bits(mask: usize) -> u32 {
    // EC level M indicator bits = 00
    let data = (0b00u32 << 3) | mask as u32;
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ if rem >> 9 & 1 == 1 { 0x537 } else { 0 };
    }
    ((data << 10) | (rem & 0x3ff)) ^ 0x5412
}
fn draw_format(m: &mut Matrix, mask: usize) {
    let bits = format_bits(mask);
    let size = m.size;
    let bit = |i: u32| (bits >> i) & 1 == 1;
    // first copy
    for i in 0..6 { m.set(8, i as i32, bit(i)); }
    m.set(8, 7, bit(6));
    m.set(8, 8, bit(7));
    m.set(7, 8, bit(8));
    for i in 9..15 { m.set((14 - i) as i32, 8, bit(i)); }
    // second copy
    for i in 0..8u32 { m.set((size - 1 - i as usize) as i32, 8, bit(i)); }
    for i in 8..15u32 { m.set(8, (size - 15 + i as usize) as i32, bit(i)); }
    m.set(8, (size - 8) as i32, true); // dark module
}
fn draw_version(m: &mut Matrix, version: usize) {
    let mut rem = version as u32;
    for _ in 0..12 {
        rem = (rem << 1) ^ if rem >> 11 & 1 == 1 { 0x1f25 } else { 0 };
    }
    let bits = ((version as u32) << 12) | (rem & 0xfff);
    for i in 0..18 {
        let dark = (bits >> i) & 1 == 1;
        m.set((i / 3) as i32, (m.size - 11 + i % 3) as i32, dark);
        m.set((m.size - 11 + i % 3) as i32, (i / 3) as i32, dark);
    }
}

fn mask_applies(mask: usize, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => (x / 3 + y / 2) % 2 == 0,
        5 => { let p = x * y; p % 2 + p % 3 == 0 }
        6 => { let p = x * y; (p % 2 + p % 3) % 2 == 0 }
        _ => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
    }
}

fn place_data(m: &mut Matrix, message: &[u8], version: usize, mask: usize) {
    let mut bits: Vec<bool> = Vec::new();
    for &b in message {
        for i in (0..8).rev() { bits.push((b >> i) & 1 == 1); }
    }
    for _ in 0..REMAINDER_BITS[version - 1] { bits.push(false); }
    let size = m.size as i32;
    let mut idx = 0usize;
    let mut upward = true;
    let mut x = size - 1;
    while x > 0 {
        if x == 6 { x -= 1; } // skip timing column
        for vert in 0..size {
            let y = if upward { size - 1 - vert } else { vert };
            for dx in 0..2 {
                let xx = x - dx;
                if m.modules[y as usize][xx as usize].is_none() {
                    let mut dark = bits.get(idx).copied().unwrap_or(false);
                    idx += 1;
                    if mask_applies(mask, xx as usize, y as usize) { dark = !dark; }
                    m.set(xx, y, dark);
                }
            }
        }
        upward = !upward;
        x -= 2;
    }
}

// ------------------------------------------------------------ penalty
fn penalty(m: &Matrix) -> i64 {
    let size = m.size;
    let mut score: i64 = 0;
    // Rule 1: runs of >=5 same color in rows/columns
    for horizontal in [true, false] {
        for a in 0..size {
            let mut run_color = m.get(if horizontal { 0 } else { a }, if horizontal { a } else { 0 });
            let mut run_len = 1usize;
            for b in 1..size {
                let c = m.get(if horizontal { b } else { a }, if horizontal { a } else { b });
                if c == run_color { run_len += 1; } else {
                    if run_len >= 5 { score += 3 + (run_len - 5) as i64; }
                    run_color = c;
                    run_len = 1;
                }
            }
            if run_len >= 5 { score += 3 + (run_len - 5) as i64; }
        }
    }
    // Rule 2: 2x2 blocks
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = m.get(x, y);
            if c == m.get(x + 1, y) && c == m.get(x, y + 1) && c == m.get(x + 1, y + 1) {
                score += 3;
            }
        }
    }
    // Rule 3: finder-like patterns
    let pat1 = [true, false, true, true, true, false, true, false, false, false, false];
    let pat2 = [false, false, false, false, true, false, true, true, true, false, true];
    for horizontal in [true, false] {
        for a in 0..size {
            for b in 0..=size.saturating_sub(11) {
                let mut ok1 = true;
                let mut ok2 = true;
                for k in 0..11 {
                    let c = m.get(if horizontal { b + k } else { a }, if horizontal { a } else { b + k });
                    if c != pat1[k] { ok1 = false; }
                    if c != pat2[k] { ok2 = false; }
                }
                if ok1 || ok2 { score += 40; }
            }
        }
    }
    // Rule 4: dark ratio
    let dark = (0..size).map(|y| (0..size).filter(|&x| m.get(x, y)).count()).sum::<usize>();
    let total = size * size;
    let percent = dark as f64 * 100.0 / total as f64;
    let lower = ((percent / 5.0).floor() * 5.0 - 50.0).abs() / 5.0;
    let upper = ((percent / 5.0).ceil() * 5.0 - 50.0).abs() / 5.0;
    score += (lower.min(upper) as i64) * 10;
    score
}

/// Encode `data` as a QR matrix (true = dark module), EC level M,
/// smallest version 1..=20 that fits. None if too long (>666 bytes).
pub fn encode(data: &[u8]) -> Option<Vec<Vec<bool>>> {
    for version in 1..=20 {
        if let Some(cw) = encode_data_codewords(data, version) {
            let message = final_message(&cw, version);
            let mut best: Option<(i64, Matrix)> = None;
            for mask in 0..8 {
                let mut m = Matrix::new(version);
                draw_function_patterns(&mut m, version);
                place_data(&mut m, &message, version, mask);
                draw_format(&mut m, mask);
                let p = penalty(&m);
                if best.as_ref().map(|(bp, _)| p < *bp).unwrap_or(true) {
                    best = Some((p, m));
                }
            }
            let (_, m) = best?;
            return Some((0..m.size).map(|y| (0..m.size).map(|x| m.get(x, y)).collect()).collect());
        }
    }
    None
}

/// Render as terminal text: 4-module quiet zone, half-block chars,
/// ANSI black-on-white when `color` is true so it scans on any theme.
pub fn render(data: &[u8], color: bool) -> Option<String> {
    let modules = encode(data)?;
    let size = modules.len();
    let quiet = 4usize;
    let total = size + quiet * 2;
    let dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= quiet + size || y >= quiet + size { false }
        else { modules[y - quiet][x - quiet] }
    };
    let mut out = String::new();
    let mut y = 0;
    while y < total {
        for x in 0..total {
            let top = dark(x, y);
            let bottom = if y + 1 < total { dark(x, y + 1) } else { false };
            if color {
                // fg = top color, bg = bottom color, char = upper half
                let fg = if top { 30 } else { 97 };
                let bg = if bottom { 40 } else { 107 };
                out.push_str(&format!("\x1b[{};{}m\u{2580}", fg, bg));
            } else {
                out.push(match (top, bottom) {
                    (true, true) => '\u{2588}',
                    (true, false) => '\u{2580}',
                    (false, true) => '\u{2584}',
                    (false, false) => ' ',
                });
            }
        }
        if color { out.push_str("\x1b[0m"); }
        out.push('\n');
        y += 2;
    }
    Some(out)
}
