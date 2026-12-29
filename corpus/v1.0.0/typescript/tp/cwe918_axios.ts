import axios from "axios";

export async function proxyGet(endpoint: string) {
  const r = await axios.get(endpoint);
  return r.data;
}
