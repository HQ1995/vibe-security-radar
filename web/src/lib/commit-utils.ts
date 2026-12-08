export function formatPublished(published: string): string {
  if (!published) return "";
  if (/^\d{4}$/.test(published)) return published;
  if (/^\d{4}-\d{2}$/.test(published)) {
    const year = Number(published.slice(0, 4));
    const month = Number(published.slice(5, 7));
    if (month < 1 || month > 12) return published;
    const date = new Date(Date.UTC(year, month - 1, 1));
    if (isNaN(date.getTime())) return published;
    return date.toLocaleDateString("en-US", {
      year: "numeric",
      month: "short",
      timeZone: "UTC",
    });
  }
  try {
    if (/^\d{4}-\d{2}-\d{2}$/.test(published)) {
      const year = Number(published.slice(0, 4));
      const month = Number(published.slice(5, 7));
      const day = Number(published.slice(8, 10));
      const date = new Date(Date.UTC(year, month - 1, day));
      if (
        isNaN(date.getTime()) ||
        date.getUTCFullYear() !== year ||
        date.getUTCMonth() !== month - 1 ||
        date.getUTCDate() !== day
      ) {
        return published;
      }
      return date.toLocaleDateString("en-US", {
        year: "numeric",
        month: "short",
        day: "numeric",
        timeZone: "UTC",
      });
    }
    const date = new Date(published);
    if (isNaN(date.getTime())) return published;
    return date.toLocaleDateString("en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    });
  } catch {
    return published;
  }
}

