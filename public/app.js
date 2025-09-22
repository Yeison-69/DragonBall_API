const API = "http://localhost:3000";
let accessToken = null;

// ==================== LOGIN ====================
document.getElementById("loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;

  const res = await fetch(`${API}/v1/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });

  if (!res.ok) {
    document.getElementById("loginStatus").innerText = "❌ Usuario o contraseña incorrectos";
    return;
  }

  const data = await res.json();
  accessToken = data.accessToken;
  document.getElementById("loginStatus").innerText = `✅ Bienvenido ${data.user.username}`;
  cargarPersonajes();
});

// ==================== LISTA ====================
async function cargarPersonajes() {
  const res = await fetch(`${API}/personajes`);
  const data = await res.json();
  const lista = document.getElementById("lista");
  lista.innerHTML = "";

  const personajes = data.results || data;
  personajes.forEach(p => {
    const div = document.createElement("div");
    div.className = "personaje";
    div.innerHTML = `
      <img src="${p.imagen || "https://via.placeholder.com/120"}" alt="${p.nombre}" style="width:120px; height:120px;"><br>
      <strong>${p.nombre}</strong> (${p.raza}) - Universo ${p.universo}
      <br><em>${p.transformacion || "Normal"}</em>
      <br><small>ID: ${p.id}</small>
      <br>
      <button onclick="eliminarPersonaje(${p.id})">🗑 Eliminar</button>
    `;
    lista.appendChild(div);
  });
}

// ==================== CREAR ====================
document.getElementById("crearForm").addEventListener("submit", async e => {
  e.preventDefault();
  if (!accessToken) {
    alert("Primero inicia sesión como admin o seller");
    return;
  }

  const nombre = document.getElementById("nombre").value;
  const raza = document.getElementById("raza").value;
  const universo = document.getElementById("universo").value;
  const transformacion = document.getElementById("transformacion").value;
  const imagen = document.getElementById("imagen").value;

  const res = await fetch(`${API}/personajes`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${accessToken}`,
      "Idempotency-Key": crypto.randomUUID()
    },
    body: JSON.stringify({ nombre, raza, universo, transformacion, imagen })
  });

  if (res.ok) {
    alert("✅ Personaje creado");
    e.target.reset();
    cargarPersonajes();
  } else {
    const err = await res.json();
    alert("❌ Error: " + err.detail);
  }
});

// ==================== ACTUALIZAR ====================
document.getElementById("updateForm").addEventListener("submit", async e => {
  e.preventDefault();
  if (!accessToken) {
    alert("Primero inicia sesión como admin o seller");
    return;
  }

  const id = document.getElementById("updateId").value;
  const nuevaTransf = document.getElementById("newTransformacion").value;

  // primero obtenemos el ETag
  const resGet = await fetch(`${API}/personajes/${id}`);
  const etag = resGet.headers.get("ETag");

  if (!etag) {
    alert("❌ No se encontró personaje o falta ETag");
    return;
  }

  const res = await fetch(`${API}/personajes/${id}`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${accessToken}`,
      "If-Match": etag
    },
    body: JSON.stringify({ transformacion: nuevaTransf })
  });

  if (res.ok) {
    alert("✅ Personaje actualizado");
    cargarPersonajes();
  } else {
    const err = await res.json();
    alert("❌ Error: " + err.detail);
  }
});

// ==================== ELIMINAR ====================
async function eliminarPersonaje(id) {
  if (!accessToken) {
    alert("Debes iniciar sesión como admin");
    return;
  }

  if (!confirm("¿Seguro que quieres eliminar este personaje?")) return;

  const res = await fetch(`${API}/personajes/${id}`, {
    method: "DELETE",
    headers: { "Authorization": `Bearer ${accessToken}` }
  });

  if (res.status === 204) {
    alert("✅ Personaje eliminado");
    cargarPersonajes();
  } else {
    const err = await res.json();
    alert("❌ Error: " + err.detail);
  }
}
