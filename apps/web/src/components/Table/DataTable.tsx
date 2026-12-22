import type { ReactNode } from "react";

export type Column<Row> = {
  /** The heading. An empty one is for a column of buttons. */
  label: string;
  className?: string;
  cell: (row: Row) => ReactNode;
};

type DataTableProps<Row> = {
  rows: Row[];
  columns: Column<Row>[];
  rowKey: (row: Row) => string;
  /** A row on a phone, where the table becomes a list. */
  card: (row: Row) => ReactNode;
};

export function DataTable<Row>({ rows, columns, rowKey, card }: DataTableProps<Row>) {
  return (
    <>
      <div className="hidden overflow-x-auto md:block">
        <table className="data-table">
          <thead>
            <tr>
              {columns.map(({ label }, index) => (
                <th key={label || index} scope="col">
                  {label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={rowKey(row)} className="focus-within:bg-raised hover:bg-raised">
                {columns.map(({ label, className, cell }, index) => (
                  <td key={label || index} className={className}>
                    {cell(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul className="md:hidden">
        {rows.map((row) => (
          <li key={rowKey(row)} className="border-b border-divider px-4 py-3 last:border-b-0">
            {card(row)}
          </li>
        ))}
      </ul>
    </>
  );
}
