import { health } from "../lib/api.js";
import { showBackendStatus } from "../lib/status.js";

showBackendStatus(document.getElementById("backend-status"), health);
