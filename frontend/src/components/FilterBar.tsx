import React, { useEffect, useState } from "react";
import { api } from "../api";

interface FilterBarProps {
  appliedFilter: string;
  onApply: (expr: string) => void;
}

const QUICK_FILTERS = [
  'tls.pqc == false',
  'parity.score < 90',
  'tls.psk == true',
  'protocol contains "H2"'
];

export const FilterBar: React.FC<FilterBarProps> = ({ appliedFilter, onApply }) => {
  const [draft, setDraft] = useState(appliedFilter);
  const [valid, setValid] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  useEffect(() => {
    setDraft(appliedFilter);
  }, [appliedFilter]);

  useEffect(() => {
    let active = true;
    const handle = window.setTimeout(async () => {
      try {
        const res = await api.validateFilter(draft);
        if (!active) return;
        setValid(res.valid);
        setErrMsg(res.error || "");
      } catch {
        // Ignore transient validation errors during startup
      }
    }, 120);
    return () => {
      active = false;
      window.clearTimeout(handle);
    };
  }, [draft]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (valid) {
      onApply(draft.trim());
    }
  };

  return (
    <form className="filter-bar" onSubmit={handleSubmit}>
      <span className="toolbar-label" style={{ fontWeight: 600 }}>
        Filter:
      </span>
      <div className="filter-input-wrap">
        <svg
          className="filter-icon"
          viewBox="0 0 16 16"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M2.5 3.5h11l-4.2 5v4l-2.6-1.3V8.5l-4.2-5z"
            stroke="currentColor"
            strokeWidth="1.3"
            strokeLinejoin="round"
          />
        </svg>
        <input
          type="text"
          className={`filter-input ${
            draft.trim() === "" ? "" : valid ? "filter-valid" : "filter-invalid"
          }`}
          placeholder='Apply a display filter... e.g. sni == "www.google.com" && parity.score < 90'
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          title={errMsg || "Wireshark-style display filter"}
        />
      </div>
      <button type="submit" className="btn" disabled={!valid}>
        Apply
      </button>
      <button
        type="button"
        className="btn"
        onClick={() => {
          setDraft("");
          onApply("");
        }}
      >
        Clear
      </button>

      {QUICK_FILTERS.map((q) => (
        <button
          key={q}
          type="button"
          className={`chip ${appliedFilter === q ? "chip-active" : ""}`}
          onClick={() => {
            setDraft(q);
            onApply(q);
          }}
        >
          {q}
        </button>
      ))}
    </form>
  );
};
