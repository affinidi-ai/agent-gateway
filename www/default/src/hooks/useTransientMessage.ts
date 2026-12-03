import { useCallback, useEffect, useRef, useState } from 'react';

/**
 * A message that clears itself a while after it is shown. Showing another message, or
 * clearing it, cancels the pending clear, and so does unmounting.
 */
export function useTransientMessage(): [
  string | null,
  (message: string | null, ms?: number) => void,
] {
  const [message, setMessage] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const cancel = useCallback(() => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  }, []);

  useEffect(() => cancel, [cancel]);

  const show = useCallback(
    (next: string | null, ms = 3000) => {
      cancel();
      setMessage(next);
      if (next !== null) {
        timer.current = setTimeout(() => {
          timer.current = null;
          setMessage(null);
        }, ms);
      }
    },
    [cancel]
  );

  return [message, show];
}
