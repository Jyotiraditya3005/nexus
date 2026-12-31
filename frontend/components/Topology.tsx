"use client";

import { Background, BackgroundVariant, Handle, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo } from "react";
import { time } from "@/lib/format";
import { stagesOf, type Stage, type StageState } from "@/lib/topology";
import type { AuditEvent, Execution } from "@/lib/types";

const COLOR: Record<StageState, string> = { idle: "#8492a3", active: "#eda23e", waiting: "#eda23e", done: "#35d0c0", blocked: "#f4788a" };
const MARK: Record<StageState, string> = { idle: "○", active: "…", waiting: "⏸", done: "✓", blocked: "✕" };
const WIDTH = 168;

function StageNode({ data }: NodeProps<Node<Stage & Record<string, unknown>>>) {
  const color = COLOR[data.state];
  return (
    <div className="rounded bg-panelRaised px-3 py-2 text-center" style={{ width: WIDTH, border: `1.5px ${data.state === "idle" ? "dashed" : "solid"} ${color}` }}>
      <Handle type="target" position={Position.Left} style={{ background: color, border: 0 }} />
      <div className="truncate text-xs text-ink" title={data.label}><span aria-hidden style={{ color }}>{MARK[data.state]}</span> {data.label}</div>
      <div className="mt-0.5 truncate text-[11px] text-inkDim">{data.sub ?? "\u00a0"}</div>
      <div className="text-[11px] text-inkFaint">{data.at ? time(data.at) : "\u00a0"}</div>
      <Handle type="source" position={Position.Right} style={{ background: color, border: 0 }} />
    </div>
  );
}
const nodeTypes = { stage: StageNode };

export function Topology({ execution, events }: { execution: Execution; events: AuditEvent[] }) {
  const { nodes, edges, stages } = useMemo(() => {
    const stages = stagesOf(execution, events);
    const perRow = 4;
    const nodes = stages.map((s, i) => ({
      id: s.id, type: "stage", data: { ...s }, draggable: false,
      position: { x: (i % perRow) * (WIDTH + 48), y: Math.floor(i / perRow) * 120 },
    }));
    // A single chain: a call only reaches the server through every gate before it.
    const edges: Edge[] = stages.slice(1).map((s, i) => ({
      id: `${stages[i]!.id}-${s.id}`, source: stages[i]!.id, target: s.id, type: "smoothstep",
      animated: s.state === "active" || s.state === "waiting", style: { stroke: COLOR[s.state], strokeWidth: 1.5 },
    }));
    return { nodes, edges, stages };
  }, [execution, events]);

  return (
    <>
      <div className="h-[280px]" aria-hidden>
        <ReactFlow
          key={`${execution.id}-${nodes.length}`} nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView
          fitViewOptions={{ padding: 0.08, maxZoom: 1.1 }} minZoom={0.3} nodesDraggable={false} nodesConnectable={false}
          elementsSelectable={false} zoomOnScroll={false} preventScrolling={false} colorMode="dark"
        >
          <Background variant={BackgroundVariant.Dots} color="#26303c" gap={20} size={1} />
        </ReactFlow>
      </div>
      <ol className="sr-only">
        {stages.map((s) => <li key={s.id}>{`${s.label}: ${s.state}${s.sub ? ` (${s.sub})` : ""}`}</li>)}
      </ol>
    </>
  );
}
