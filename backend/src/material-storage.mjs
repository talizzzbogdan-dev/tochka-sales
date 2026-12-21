// The material key remains private. D1 is the source of truth for publication and entitlements.
export function materialStore(env) {
  if(env.MATERIALS_KV) {
    const kv=env.MATERIALS_KV;
    return {
      async put(key,data) { return kv.put(key,data.buffer.slice(data.byteOffset,data.byteOffset+data.byteLength)); },
      async get(key) { const body=await kv.get(key,{type:"stream",cacheTtl:30});return body===null?null:{body}; },
      async head(key) { const body=await kv.get(key,{type:"stream",cacheTtl:30});if(body===null)return null;await body.cancel();return {}; },
      async delete(key) { return kv.delete(key); }
    };
  }
  // Optional future R2 upgrade. Do not bind both storage backends to the same deployment.
  return env.MATERIALS || null;
}
