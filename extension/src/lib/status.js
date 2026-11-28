// Shows whether the backend is reachable, in any page that has a status element.

export async function showBackendStatus(node, healthCall) {
  node.className = "status";
  node.textContent = "Checking backend…";
  try {
    const info = await healthCall();
    node.classList.add("ok");
    node.textContent = `Backend connected (engine ${info.riskintel_version}, analyser ${info.analyzer_version})`;
    return info;
  } catch (err) {
    node.classList.add("error");
    node.textContent = err.message;
    return null;
  }
}
