// OMP loads interactive mode lazily. Register its stock painter before our override.
import "@oh-my-pi/pi-coding-agent/modes/interactive-mode";
import type { UiNode } from "@oh-my-pi/pi-tui";
import { defineRolePainter, roleOf, type Painter } from "@oh-my-pi/pi-tui/term/paint";
import { visibleWidth } from "@oh-my-pi/pi-tui/text/width";
import { bgSgr, type ColorDepth, fgSgr } from "@oh-my-pi/pi-tui/theme/color";

// Two pixel rows per terminal cell. The ascenders, the low p and the cut corners
// are drawn by hand; the whole face leans forward before the extrusion is added.
const FACE = [
	"....   ###....###  .......  ####  .......  ..#####..  .......  .......",
	"....   ###....###  .......  .###  .......  .#######.  .......  .......",
	"....   ###....###  .......  .###  .......  ###...###  .......  .......",
	"....   ###...###.  .......  .###  .......  ###...###  .......  .......",
	"....   ###...###.  ##...##  .###  ##.###.  ###...###  ##.###.  .######",
	"####   .##...###.  ##...##  .###  #######  ###...###  #######  #######",
	"....   .###.###..  ##...##  .###  ###..##  ###...###  ###..##  ###....",
	".###   .###.###..  ##...##  .###  ##...##  ###...###  ##...##  .#####.",
	"....   ..#####...  ##...##  .###  ##...##  ###...###  ##...##  ....###",
	"..##   ..#####...  ##...##  .###  ##...##  ###...###  ##...##  ....###",
	"....   ...###....  ###.###  .###  ##...##  .#######.  #######  #######",
	"....   ...###....  .###.##  ..##  ##...##  ..#####..  ######.  ######.",
	"....   ..........  .......  ....  .......  .........  ##.....  .......",
	"....   ..........  .......  ....  .......  .........  ##.....  .......",
	"....   ..........  .......  ....  .......  .........  ##.....  .......",
].map((row, y) => " ".repeat(Math.floor((14 - y) / 4)) + row);

const WORDMARK_WIDTH = Math.max(...FACE.map(row => row.length)) + 1;
const HEIGHT = FACE.length + 2;
const ink = (x: number, y: number) => FACE[y]?.[x] === "#";

// Each stripe goes from OMP pink through violet to cyan. Crossing from the
// dark horizon to the white reflection in one pixel gives the face its chrome.
const SWATCHES = {
	glint: ["#fff2ff", "#f4f1ff", "#e3ffff"],
	rim: ["#ffafe5", "#c7bcff", "#98fffa"],
	face: ["#fb4fc6", "#9974ff", "#23e8eb"],
	deep: ["#ac268f", "#5d43bf", "#10839e"],
	horizon: ["#601454", "#35306d", "#0c516b"],
	edge: ["#922a8e", "#6249ab", "#2583a0"],
	shadow: ["#452041", "#352751", "#1c4051"],
} as const;
type Stripe = keyof typeof SWATCHES;
const BANDS: readonly Stripe[] = [
	"rim", "face", "face", "deep", "deep", "horizon", "glint", "rim",
	"face", "face", "deep", "rim", "deep", "deep", "rim",
];
const RAMPS = Object.fromEntries(Object.entries(SWATCHES).map(([key, stops]) => {
	const colors = stops.map(stop => Bun.color(stop, "[rgb]")!);
	const ramp = Array.from({ length: WORDMARK_WIDTH }, (_, x) => {
		const t = 2 * x / (WORDMARK_WIDTH - 1);
		const i = Math.min(1, Math.floor(t));
		const rgb = colors[i]!.map((a, channel) => Math.round(a + (colors[i + 1]![channel]! - a) * (t - i)));
		return "#" + rgb.map(value => value.toString(16).padStart(2, "0")).join("");
	});
	return [key, ramp];
})) as Record<Stripe, string[]>;

const SMALL = [
	"█   █      █       ▄▀▀▄",
	"█   █ █  █ █ █▀▀▄  █  █ █▀▀▄ ▄▀▀",
	" ▀▄▀  ▀▄▄█ █ █  █  ▀▄▄▀ █▄▄▀ ▄▄▀",
	"                        █",
];
const SMALL_WIDTH = Math.max(...SMALL.map(row => row.length));
const NAME = "VulnOps";

function tint(row: string, width: number, stripe: Stripe, depth: ColorDepth): string {
	return [...row].map((ch, x) => {
		if (ch === " ") return ch;
		const at = Math.round(x * (WORDMARK_WIDTH - 1) / (width - 1));
		return fgSgr(RAMPS[stripe][at]!, depth) + ch;
	}).join("") + "\x1b[0m";
}

function pixel(x: number, y: number, sweep: number): string {
	if (ink(x, y)) {
		const glint = Math.abs(x + y * 0.75 - sweep) <= 1.4;
		const stripe = glint ? "glint" : !ink(x, y - 1) ? "rim" : BANDS[y]!;
		return RAMPS[stripe][x]!;
	}
	if (ink(x - 1, y - 1)) return RAMPS.edge[x]!;
	if (ink(x - 1, y - 2)) return RAMPS.shadow[x]!;
	return "";
}

/** The welcome card's three-second intro sweeps a reflection over the chrome. */
function wordmark(room: number, progress: number, depth: ColorDepth): string[] {
	if (room < NAME.length) return [];
	if (room < SMALL_WIDTH) return [tint(NAME, NAME.length, "face", depth)];
	if (room < WORDMARK_WIDTH) return SMALL.map((row, y) => tint(row, SMALL_WIDTH, y === 0 ? "rim" : "face", depth));

	const sweep = progress < 1 ? -5 + progress * (WORDMARK_WIDTH + HEIGHT + 10) : -5;
	const rows: string[] = [];
	for (let y = 0; y < HEIGHT; y += 2) {
		let row = "";
		let foreground = "";
		let background = "";
		for (let x = 0; x < WORDMARK_WIDTH; x++) {
			const top = pixel(x, y, sweep);
			const bottom = pixel(x, y + 1, sweep);
			const fg = top || bottom;
			const bg = top && bottom ? bottom : "";
			if (fg !== foreground) row += fgSgr(fg, depth);
			if (bg !== background) row += bgSgr(bg, depth);
			foreground = fg;
			background = bg;
			row += top ? "▀" : bottom ? "▄" : " ";
		}
		rows.push(row + "\x1b[0m");
	}
	return rows;
}

function findRole(node: UiNode, role: string): UiNode | undefined {
	if (roleOf(node) === role) return node;
	for (const child of node.children()) {
		const found = findRole(child, role);
		if (found) return found;
	}
}

function centered(line: string, columns: number): string {
	return " ".repeat(Math.max(0, Math.floor((columns - visibleWidth(line)) / 2))) + line;
}

const paintWelcome: Painter = (node, cx) => {
	const room = Math.max(0, cx.width - 2);
	const props = node.props() as { term?: { introStart?: number | null; version?: string } };
	const start = props.term?.introStart;
	const progress = start == null || cx.reduceMotion ? 1 : Math.max(0, cx.now(true) - start) / 3000;
	const art = wordmark(room, progress, cx.theme.depth);
	const width = art.reduce((widest, line) => Math.max(widest, visibleWidth(line)), 0);
	const indent = " ".repeat(Math.max(0, Math.floor((cx.width - width) / 2)));
	const rows = art.map(line => indent + line);
	if (!rows.length) return { rows };
	// Reuse OMP's semantic version and tip nodes, including their update status and links.
	const version = findRole(node, "omp.welcome.version");
	if (version && visibleWidth(`v${props.term?.version ?? ""}`) <= room) {
		let label = cx.paint(version, room).rows[0]?.trimEnd();
		if (label) {
			if (cx.width >= 50 && visibleWidth(label) + 12 <= room) {
				const left = fgSgr("#a54394", cx.theme.depth) + "░▒▓▀\x1b[0m";
				const right = fgSgr("#398a9c", cx.theme.depth) + "▀▓▒░\x1b[0m";
				label = `${left}  ${label}  ${right}`;
			}
			rows.push(centered(label, cx.width));
		}
	}
	const tip = cx.width >= 50 ? findRole(node, "omp.welcome.tip") : undefined;
	if (tip) {
		const lines = cx.paint(tip, Math.min(room, 72)).rows;
		if (lines.length) rows.push("", ...lines.map(line => centered(line.trimEnd(), cx.width)));
	}
	return { rows };
};

export default function vulnopsWelcome() {
	if (process.stdin.isTTY && process.stdout.isTTY) defineRolePainter("card", "omp.welcome", paintWelcome);
}
