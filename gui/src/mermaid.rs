//! Mermaid flowcharts in the docs, drawn natively: the docs use fenced `mermaid` blocks that
//! GitHub renders, and without this the GUI showed them as code. Covers what flowcharts
//! need (`flowchart`/`graph` with a direction, `[box]` `{decision}` `(round)` nodes and
//! `-->` `---` `-.->` `==>` edges with optional `|labels|`); any other diagram stays a
//! code block.

use std::collections::BTreeMap;

use gpui_kit::component::text::{MarkdownNode, markdown_ast};
use gpui_kit::*;

use crate::theme::{mono, pal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Box,
    Round,
    Decision,
}

#[derive(Clone, Debug)]
pub struct Node {
    /// The id the source uses; drawing needs only the label.
    #[allow(dead_code)]
    pub id: String,
    pub label: String,
    pub shape: Shape,
}

#[derive(Clone, Debug)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub label: Option<String>,
    pub dotted: bool,
}

#[derive(Clone, Debug)]
pub struct Flowchart {
    /// Left to right (LR/RL) rather than top down (TD/TB/BT).
    pub horizontal: bool,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

/// An edge's start and end points and whether it is dotted.
type EdgeEnds = ((f32, f32), (f32, f32), bool);

/// Where everything goes, in pixels from the diagram's top left.
#[derive(Clone, Debug)]
pub struct Layout {
    pub width: f32,
    pub height: f32,
    /// (x, y, width, height) per node.
    pub boxes: Vec<(f32, f32, f32, f32)>,
}

const NODE_HEIGHT: f32 = 34.0;
const CHAR_WIDTH: f32 = 7.4;
const RANK_GAP: f32 = 56.0;
const NODE_GAP: f32 = 16.0;
const MARGIN: f32 = 8.0;
/// About the doc column's width (it is capped at 860 px).
const MAX_WIDTH: f32 = 820.0;

/// A node reference with its optional shape and label: `A`, `A[label]`, `A{label}`, `A(label)`.
fn parse_node(text: &str) -> Option<(String, Option<(String, Shape)>)> {
    let text = text.trim();
    let id_end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .unwrap_or(text.len());
    let id = &text[..id_end];
    if id.is_empty() {
        return None;
    }
    let rest = text[id_end..].trim();
    if rest.is_empty() {
        return Some((id.to_string(), None));
    }
    let (open, close, shape) = match rest.chars().next()? {
        '[' => ('[', ']', Shape::Box),
        '{' => ('{', '}', Shape::Decision),
        '(' => ('(', ')', Shape::Round),
        _ => return None,
    };
    let inner = rest
        .trim_start_matches(open)
        .trim_end_matches(close)
        .trim()
        .trim_matches('"');
    Some((id.to_string(), Some((inner.to_string(), shape))))
}

/// The arrows a line may use, longest first so `-.->` is not read as `--`.
const ARROWS: [(&str, bool); 5] = [
    ("-.->", true),
    ("==>", false),
    ("-->", false),
    ("---", false),
    ("-.-", true),
];

/// Parses a flowchart; `None` for anything else (sequence diagrams, classes, ...).
pub fn parse(source: &str) -> Option<Flowchart> {
    let mut lines = source
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("%%"));
    let header = lines.next()?;
    let mut words = header.split_whitespace();
    if !matches!(words.next()?, "flowchart" | "graph") {
        return None;
    }
    let horizontal = matches!(words.next().unwrap_or("TD"), "LR" | "RL");
    let mut chart = Flowchart {
        horizontal,
        nodes: Vec::new(),
        edges: Vec::new(),
    };
    let mut index = BTreeMap::<String, usize>::new();
    let mut node = |chart: &mut Flowchart, text: &str| -> Option<usize> {
        let (id, labelled) = parse_node(text)?;
        let at = *index.entry(id.clone()).or_insert_with(|| {
            chart.nodes.push(Node {
                id: id.clone(),
                label: id.clone(),
                shape: Shape::Box,
            });
            chart.nodes.len() - 1
        });
        if let Some((label, shape)) = labelled {
            chart.nodes[at].label = label;
            chart.nodes[at].shape = shape;
        }
        Some(at)
    };
    for line in lines {
        let line = line.trim_end_matches(';');
        if line.starts_with("classDef")
            || line.starts_with("class ")
            || line.starts_with("style")
            || line.starts_with("linkStyle")
            || line == "end"
            || line.starts_with("subgraph")
        {
            continue;
        }
        let arrow = ARROWS
            .iter()
            .filter_map(|(a, dotted)| line.find(a).map(|at| (at, *a, *dotted)))
            .min_by_key(|(at, _, _)| *at);
        let Some((at, arrow, dotted)) = arrow else {
            node(&mut chart, line)?;
            continue;
        };
        let left = &line[..at];
        let mut right = line[at + arrow.len()..].trim();
        let mut label = None;
        if let Some(rest) = right.strip_prefix('|')
            && let Some(end) = rest.find('|')
        {
            label = Some(rest[..end].trim().to_string());
            right = rest[end + 1..].trim();
        }
        let from = node(&mut chart, left)?;
        let to = node(&mut chart, right)?;
        chart.edges.push(Edge {
            from,
            to,
            label,
            dotted,
        });
    }
    (!chart.nodes.is_empty()).then_some(chart)
}

/// Ranks by longest path from the sources (a cycle's back edges are ignored), nodes in a
/// rank ordered by the mean position of their predecessors.
pub fn layout(chart: &Flowchart) -> Layout {
    let count = chart.nodes.len();
    let mut rank = vec![0usize; count];
    // Bellman-style relaxation, bounded so a cycle cannot loop forever.
    for _ in 0..count {
        let mut changed = false;
        for edge in &chart.edges {
            if edge.from != edge.to
                && rank[edge.to] < rank[edge.from] + 1
                && rank[edge.from] < count
            {
                rank[edge.to] = rank[edge.from] + 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let ranks = rank.iter().copied().max().map_or(0, |m| m + 1);
    let mut columns: Vec<Vec<usize>> = vec![Vec::new(); ranks];
    for (i, r) in rank.iter().enumerate() {
        columns[*r].push(i);
    }
    let mut position = vec![0f32; count];
    for column in &mut columns {
        let key = |n: usize, position: &[f32]| {
            let preds: Vec<f32> = chart
                .edges
                .iter()
                .filter(|e| e.to == n && rank[e.from] < rank[n])
                .map(|e| position[e.from])
                .collect();
            if preds.is_empty() {
                n as f32
            } else {
                preds.iter().sum::<f32>() / preds.len() as f32
            }
        };
        let mut keyed: Vec<(f32, usize)> =
            column.iter().map(|n| (key(*n, &position), *n)).collect();
        keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        *column = keyed.into_iter().map(|(_, n)| n).collect();
        for (slot, n) in column.iter().enumerate() {
            position[*n] = slot as f32;
        }
    }
    let width_of =
        |n: usize| (chart.nodes[n].label.chars().count() as f32 * CHAR_WIDTH + 28.0).max(84.0);
    let mut boxes = vec![(0f32, 0f32, 0f32, NODE_HEIGHT); count];
    let mut along = MARGIN;
    let mut extents = Vec::new();
    for column in &columns {
        // The column's extent across the flow, to centre it afterwards.
        let thickness = column.iter().map(|n| width_of(*n)).fold(0f32, f32::max);
        let mut across = MARGIN;
        for n in column {
            let w = width_of(*n);
            if chart.horizontal {
                boxes[*n] = (along, across, w, NODE_HEIGHT);
                across += NODE_HEIGHT + NODE_GAP;
            } else {
                boxes[*n] = (across, along, w, NODE_HEIGHT);
                across += w + NODE_GAP;
            }
        }
        extents.push(across - NODE_GAP + MARGIN);
        along += if chart.horizontal {
            thickness
        } else {
            NODE_HEIGHT
        } + RANK_GAP;
    }
    let widest = extents.iter().copied().fold(0f32, f32::max);
    for (column, extent) in columns.iter().zip(&extents) {
        let shift = (widest - extent) / 2.0;
        for n in column {
            if chart.horizontal {
                boxes[*n].1 += shift;
            } else {
                boxes[*n].0 += shift;
            }
        }
    }
    let total_along = along - RANK_GAP + MARGIN;
    let (width, height) = if chart.horizontal {
        (total_along, widest)
    } else {
        (widest, total_along)
    };
    Layout {
        width,
        height,
        boxes,
    }
}

/// Recognises fenced `mermaid` blocks it can draw (the `markdown_block_parser` hook).
pub fn parse_block(
    node: &markdown_ast::Node,
    _: &gpui_kit::component::text::MarkdownParseContext<'_>,
) -> Option<MarkdownNode> {
    let markdown_ast::Node::Code(code) = node else {
        return None;
    };
    if code.lang.as_deref() != Some("mermaid") {
        return None;
    }
    let chart = parse(&code.value)?;
    let text = chart
        .edges
        .iter()
        .map(|e| {
            format!(
                "{} -> {}",
                chart.nodes[e.from].label, chart.nodes[e.to].label
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    Some(MarkdownNode::new("mermaid", chart).text(text))
}

/// Draws a parsed flowchart (the markdown_block_renderer hook).
pub fn render_block(node: &MarkdownNode, _: &mut Window, _: &mut App) -> AnyElement {
    let Some(chart) = node.data::<Flowchart>() else {
        return div().into_any_element();
    };
    let mut chart = chart.clone();
    let mut layout = layout(&chart);
    // A left-to-right chart wider than the page reads top down instead, so it scrolls
    // with the page rather than sideways inside it.
    if chart.horizontal && layout.width > MAX_WIDTH {
        chart.horizontal = false;
        layout = self::layout(&chart);
    }
    let p = pal();
    let (line, edge_color, text, raised, accent) = (p.line, p.muted, p.text, p.raised, p.accent);
    let horizontal = chart.horizontal;
    // Edge end points, from the side of one box to the facing side of the next.
    let ends: Vec<EdgeEnds> = chart
        .edges
        .iter()
        .map(|e| {
            let a = layout.boxes[e.from];
            let b = layout.boxes[e.to];
            let forward = if horizontal { b.0 > a.0 } else { b.1 > a.1 };
            let (start, end) = match (horizontal, forward) {
                (true, true) => ((a.0 + a.2, a.1 + a.3 / 2.0), (b.0, b.1 + b.3 / 2.0)),
                (true, false) => ((a.0, a.1 + a.3 / 2.0), (b.0 + b.2, b.1 + b.3 / 2.0)),
                (false, true) => ((a.0 + a.2 / 2.0, a.1 + a.3), (b.0 + b.2 / 2.0, b.1)),
                (false, false) => ((a.0 + a.2 / 2.0, a.1), (b.0 + b.2 / 2.0, b.1 + b.3)),
            };
            (start, end, e.dotted)
        })
        .collect();
    let paint_ends = ends.clone();
    let edges = canvas(
        |_, _, _| (),
        move |bounds, (), window, _| {
            let o = bounds.origin;
            let at = |(x, y): (f32, f32)| point(o.x + px(x), o.y + px(y));
            for (start, end, dotted) in &paint_ends {
                let (dx, dy) = (end.0 - start.0, end.1 - start.1);
                let length = (dx * dx + dy * dy).sqrt().max(1.0);
                let (ux, uy) = (dx / length, dy / length);
                let mut path = PathBuilder::stroke(px(1.4));
                if *dotted {
                    // Dashes of 5 px with 4 px gaps.
                    let mut t = 0.0;
                    while t < length - 8.0 {
                        let t2 = (t + 5.0).min(length - 8.0);
                        path.move_to(at((start.0 + ux * t, start.1 + uy * t)));
                        path.line_to(at((start.0 + ux * t2, start.1 + uy * t2)));
                        t += 9.0;
                    }
                } else {
                    path.move_to(at(*start));
                    path.line_to(at((end.0 - ux * 6.0, end.1 - uy * 6.0)));
                }
                if let Ok(path) = path.build() {
                    window.paint_path(path, rgb(edge_color));
                }
                // The arrow head, filled.
                let (bx, by) = (end.0 - ux * 8.0, end.1 - uy * 8.0);
                let mut head = PathBuilder::fill();
                head.move_to(at(*end));
                head.line_to(at((bx - uy * 4.0, by + ux * 4.0)));
                head.line_to(at((bx + uy * 4.0, by - ux * 4.0)));
                head.close();
                if let Ok(head) = head.build() {
                    window.paint_path(head, rgb(edge_color));
                }
            }
        },
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full();
    let boxes = chart
        .nodes
        .iter()
        .zip(&layout.boxes)
        .map(|(n, (x, y, w, h))| {
            let base = div()
                .absolute()
                .left(px(*x))
                .top(px(*y))
                .w(px(*w))
                .h(px(*h))
                .flex()
                .items_center()
                .justify_center()
                .px_2()
                .bg(rgb(raised))
                .border_1()
                .text_color(rgb(text))
                .text_xs()
                .child(n.label.clone());
            match n.shape {
                Shape::Box => base.border_color(rgb(line)).rounded_sm(),
                Shape::Round => base.border_color(rgb(line)).rounded_full(),
                // A decision stands out by colour rather than a diamond.
                Shape::Decision => base.border_color(rgb(accent)).rounded_md(),
            }
        });
    let labels = chart.edges.iter().zip(&ends).filter_map(|(e, (s, t, _))| {
        let label = e.label.clone()?;
        let (mx, my) = (f32::midpoint(s.0, t.0), f32::midpoint(s.1, t.1));
        let w = label.chars().count() as f32 * 6.6 + 10.0;
        Some(
            div()
                .absolute()
                .left(px(mx - w / 2.0))
                .top(px(my - 9.0))
                .w(px(w))
                .h(px(18.))
                .flex()
                .items_center()
                .justify_center()
                .bg(rgb(p.editor))
                .text_color(rgb(p.muted))
                .font_family(mono())
                .text_xs()
                .child(label),
        )
    });
    div()
        .id(SharedString::from(format!(
            "mermaid-{:p}",
            node.as_text().as_ptr()
        )))
        .w_full()
        .my_2()
        .child(
            div()
                .relative()
                .w(px(layout.width))
                .h(px(layout.height))
                .child(edges)
                .children(boxes)
                .children(labels),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that would bring gpui's own `test` attribute along.
    use super::{Shape, layout, parse};

    const ARCH: &str = "flowchart LR
    A[DLL / EXE / SYS] --> B[PE parser]
    P[Matching PDB] --> C[PDB symbols and types]
    B --> D[IR]
    C --> D
    H --> V{Verification}
    V -->|verified| I[Verified C / C++ / Rust]
    V -.->|candidate| J[Candidate output]";

    #[test]
    fn parses_nodes_edges_and_labels() {
        let chart = parse(ARCH).unwrap();
        assert!(chart.horizontal);
        let v = chart.nodes.iter().position(|n| n.id == "V").unwrap();
        assert_eq!(chart.nodes[v].shape, Shape::Decision);
        assert_eq!(chart.nodes[v].label, "Verification");
        let labelled: Vec<_> = chart.edges.iter().filter_map(|e| e.label.clone()).collect();
        assert_eq!(labelled, ["verified", "candidate"]);
        assert!(chart.edges.last().unwrap().dotted);
        // H is used before it is described and keeps its id as the label.
        assert!(chart.nodes.iter().any(|n| n.id == "H" && n.label == "H"));
    }

    #[test]
    fn lays_out_ranks_in_flow_order() {
        let chart = parse(ARCH).unwrap();
        let l = layout(&chart);
        let x = |id: &str| l.boxes[chart.nodes.iter().position(|n| n.id == id).unwrap()].0;
        assert!(x("A") < x("B") && x("B") < x("D"));
        assert!(x("V") < x("I"));
        assert!(l.width > 0.0 && l.height > 0.0);
        for (i, a) in l.boxes.iter().enumerate() {
            for b in &l.boxes[i + 1..] {
                let apart =
                    a.0 + a.2 <= b.0 || b.0 + b.2 <= a.0 || a.1 + a.3 <= b.1 || b.1 + b.3 <= a.1;
                assert!(apart, "boxes overlap: {a:?} {b:?}");
            }
        }
    }

    #[test]
    fn leaves_other_diagrams_alone() {
        assert!(parse("sequenceDiagram\n A->>B: hi").is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn survives_a_cycle() {
        let chart = parse("graph TD\nA --> B\nB --> A").unwrap();
        let l = layout(&chart);
        assert_eq!(l.boxes.len(), 2);
    }
}
