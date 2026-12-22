import "@web/components/Suspense/loading.css";

const MACHINES = [6, 30, 54];
const LIGHTS = [76, 87, 98];

/** The machines report in, one light after the other. */
export function AppLoading({ label = "Opening Headquarter" }: { label?: string }) {
  return (
    <div role="status" className="app-loading">
      <svg aria-hidden="true" className="app-loading-art" viewBox="0 0 120 80">
        {MACHINES.map((y, machine) => (
          <g key={y}>
            <rect className="art-panel" x={8} y={y} width={104} height={20} rx={5} />
            <rect
              className="art-line"
              x={18}
              y={y + 8}
              width={34 - machine * 7}
              height={4}
              rx={2}
            />
            {LIGHTS.map((x, light) => (
              <g key={x}>
                <circle className="art-line" cx={x} cy={y + 10} r={3} />
                <circle
                  className="art-accent art-on"
                  cx={x}
                  cy={y + 10}
                  r={3.5}
                  style={{ animationDelay: `${machine * 0.45 + light * 0.15}s` }}
                />
              </g>
            ))}
          </g>
        ))}
      </svg>
      {label}
    </div>
  );
}
