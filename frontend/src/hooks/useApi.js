import { useCallback, useEffect, useRef, useState } from "react";
import { request } from "../services/api.js";

export default function useApi(path, intervalMs = 15000) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [updated, setUpdated] = useState(null);
  const latest = useRef(0);

  const reload = useCallback(async () => {
    const id = ++latest.current; // ignore replies to older requests
    try {
      const result = await request(path);
      if (id !== latest.current) return;
      setData(result);
      setUpdated(new Date());
      setError("");
    } catch (e) {
      if (id === latest.current) setError(e.message);
    }
  }, [path]);

  useEffect(() => {
    reload();
    const timer = setInterval(reload, intervalMs);
    return () => clearInterval(timer);
  }, [reload, intervalMs]);

  return { data, error, reload, updated };
}
