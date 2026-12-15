//! Call graph builder из captured stack chains.
//!
//! Строит граф вызовов из captured stack traces, позволяет анализировать
//! частоту путей, находить hot paths, визуализировать call graph.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

/// Узел call graph.
#[derive(Debug, Clone)]
pub struct CallNode {
    pub rva: u32,
    pub hit_count: u32,
    pub callers: HashMap<u32, u32>, // caller_rva -> count
    pub callees: HashMap<u32, u32>, // callee_rva -> count
    pub in_engine: bool,
}

impl CallNode {
    pub fn new(rva: u32, in_engine: bool) -> Self {
        Self {
            rva,
            hit_count: 0,
            callers: HashMap::new(),
            callees: HashMap::new(),
            in_engine,
        }
    }

    pub fn record_call(&mut self, caller_rva: u32, callee_rva: u32) {
        self.hit_count += 1;
        *self.callers.entry(caller_rva).or_insert(0) += 1;
        *self.callees.entry(callee_rva).or_insert(0) += 1;
    }
}

/// Call graph builder.
#[derive(Debug, Default)]
pub struct CallGraph {
    nodes: HashMap<u32, CallNode>,
    total_calls: u64,
}

impl CallGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Добавить stack trace в граф.
    pub fn add_trace(&mut self, trace: &crate::hook::stack_walker::StackTrace) {
        if trace.frames.len() < 2 {
            return;
        }

        for i in 0..trace.frames.len() - 1 {
            let caller = &trace.frames[i];
            let callee = &trace.frames[i + 1];

            // Get caller node
            let caller_node = self
                .nodes
                .entry(caller.rva)
                .or_insert_with(|| CallNode::new(caller.rva, caller.in_engine));
            caller_node.record_call(caller.rva, callee.rva);

            // Get callee node (separate mutable borrow)
            let callee_node = self
                .nodes
                .entry(callee.rva)
                .or_insert_with(|| CallNode::new(callee.rva, callee.in_engine));
            callee_node.record_call(caller.rva, callee.rva);

            self.total_calls += 1;
        }
    }

    /// Получить топ-N самых частых путей.
    pub fn top_paths(&self, n: usize) -> Vec<CallPath> {
        let mut paths = Vec::new();

        for node in self.nodes.values() {
            if node.callers.is_empty() {
                continue;
            } // entry points
            for (caller_rva, count) in &node.callers {
                paths.push(CallPath {
                    from: *caller_rva,
                    to: node.rva,
                    count: *count,
                    from_in_engine: self
                        .nodes
                        .get(caller_rva)
                        .map(|n| n.in_engine)
                        .unwrap_or(false),
                    to_in_engine: node.in_engine,
                });
            }
        }

        paths.sort_by_key(|p| std::cmp::Reverse(p.count));
        paths.truncate(n);
        paths
    }

    /// Найти все пути к заданному RVА.
    pub fn paths_to(&self, target_rva: u32) -> Vec<Vec<u32>> {
        let mut paths = Vec::new();
        let _visited: HashSet<u32> = HashSet::new();
        let mut current_path = Vec::new();

        fn dfs(
            graph: &CallGraph,
            current: u32,
            target: u32,
            visited: &mut HashSet<u32>,
            path: &mut Vec<u32>,
            paths: &mut Vec<Vec<u32>>,
        ) {
            if visited.contains(&current) {
                return;
            }
            visited.insert(current);
            path.push(current);

            if current == target {
                paths.push(path.clone());
            } else if let Some(node) = graph.nodes.get(&current) {
                for &caller in node.callers.keys() {
                    dfs(graph, caller, target, visited, path, paths);
                }
            }
            path.pop();
            visited.remove(&current);
        }

        if let Some(node) = self.nodes.get(&target_rva) {
            for &caller in node.callers.keys() {
                let mut v: HashSet<u32> = HashSet::new();
                let _p: Vec<u32> = Vec::new();
                dfs(
                    self,
                    caller,
                    target_rva,
                    &mut v,
                    &mut current_path,
                    &mut paths,
                );
            }
        }
        paths
    }

    /// Экспорт в DOT формат для Graphviz.
    pub fn to_dot(&self, label_map: &HashMap<u32, String>) -> String {
        let mut dot = String::new();
        dot.push_str("digraph callgraph {\n");
        dot.push_str("  rankdir=TB;\n");
        dot.push_str("  node [shape=box, fontname=\"Consolas\"];\n");

        for node in self.nodes.values() {
            let default_label = format!("0x{:06x}", node.rva);
            let label = label_map
                .get(&node.rva)
                .map(|s| s.as_str())
                .unwrap_or(&default_label);
            let color = if node.in_engine {
                "lightblue"
            } else {
                "lightgray"
            };
            let hit_label = format!("hits={}", node.hit_count);
            dot.push_str(&format!(
                "  n{:x} [label=\"{} ({})\", style=filled, fillcolor={}, fontsize=10];\n",
                node.rva, label, hit_label, color
            ));
        }

        for node in self.nodes.values() {
            for (callee, count) in &node.callees {
                dot.push_str(&format!(
                    "  n{:x} -> n{:x} [label=\"{}\", penwidth={}];\n",
                    node.rva,
                    callee,
                    count,
                    1.0 + (*count as f32).ln().min(5.0)
                ));
            }
        }

        dot.push_str("}\n");
        dot
    }

    /// Статистика графа.
    pub fn stats(&self) -> GraphStats {
        let engine_nodes = self.nodes.values().filter(|n| n.in_engine).count();
        let total_hits: u32 = self.nodes.values().map(|n| n.hit_count).sum();

        GraphStats {
            total_nodes: self.nodes.len(),
            engine_nodes,
            total_edges: self.nodes.values().map(|n| n.callees.len()).sum(),
            total_calls: self.total_calls,
            total_hits,
        }
    }
}

/// Путь вызова.
#[derive(Debug, Clone)]
pub struct CallPath {
    pub from: u32,
    pub to: u32,
    pub count: u32,
    pub from_in_engine: bool,
    pub to_in_engine: bool,
}

/// Статистика графа.
#[derive(Debug, Clone)]
pub struct GraphStats {
    pub total_nodes: usize,
    pub engine_nodes: usize,
    pub total_edges: usize,
    pub total_calls: u64,
    pub total_hits: u32,
}

/// Глобальный call graph для накопления за сессию.
static GLOBAL_CALL_GRAPH: OnceLock<Mutex<CallGraph>> = OnceLock::new();

fn global_call_graph() -> std::sync::MutexGuard<'static, CallGraph> {
    GLOBAL_CALL_GRAPH
        .get_or_init(|| Mutex::new(CallGraph::new()))
        .lock()
        .unwrap()
}

pub fn record_trace_in_global(trace: &crate::hook::stack_walker::StackTrace) {
    global_call_graph().add_trace(trace);
}

pub fn export_global_dot() -> String {
    let graph = global_call_graph();
    let mut labels = std::collections::HashMap::new();
    for node in graph.nodes.values() {
        labels.insert(node.rva, format!("0x{:06x}", node.rva));
    }
    graph.to_dot(&labels)
}
