import { useState, useEffect, useRef, useCallback } from 'react';

export function useWebSocket(url, { onOpen, onClose, onError } = {}) {
  const [lastMessage, setLastMessage] = useState(null);
  const [readyState, setReadyState] = useState(0);
  const wsRef = useRef(null);
  const reconnectTimer = useRef(null);
  const mountedRef = useRef(true);

  const connect = useCallback(() => {
    if (!mountedRef.current) return;
    try {
      const ws = new WebSocket(url);
      wsRef.current = ws;

      ws.onopen = () => {
        if (!mountedRef.current) return;
        setReadyState(1);
        onOpen?.();
      };

      ws.onmessage = (e) => {
        if (!mountedRef.current) return;
        setLastMessage(e.data);
      };

      ws.onclose = () => {
        if (!mountedRef.current) return;
        setReadyState(3);
        onClose?.();
        // Reconnect after 5s
        reconnectTimer.current = setTimeout(connect, 5000);
      };

      ws.onerror = () => {
        if (!mountedRef.current) return;
        setReadyState(3);
        onError?.();
      };
    } catch (e) {
      console.error('WS connection error:', e);
      reconnectTimer.current = setTimeout(connect, 5000);
    }
  }, [url, onOpen, onClose, onError]);

  useEffect(() => {
    mountedRef.current = true;
    connect();
    return () => {
      mountedRef.current = false;
      clearTimeout(reconnectTimer.current);
      wsRef.current?.close();
    };
  }, [connect]);

  const sendMessage = useCallback((data) => {
    if (wsRef.current?.readyState === 1) {
      wsRef.current.send(typeof data === 'string' ? data : JSON.stringify(data));
    }
  }, []);

  return { lastMessage, readyState, sendMessage };
}
