import os
from flask import Flask, render_template, request, redirect, url_for
from pymongo import MongoClient
import pymongo
from bson.objectid import ObjectId

app = Flask(__name__)

# =====================================================================
# CONEXIÓN A MONGODB Y CONFIGURACIÓN INICIAL (SIMULANDO ATLAS)
# =====================================================================
# En un entorno real, la URI provendría de variables de entorno (ej. dotenv)
# MONGO_URI = os.getenv("MONGO_URI", "mongodb+srv://user:pass@cluster0.mongodb.net/test")
MONGO_URI = "mongodb://localhost:27017/" # Usaremos localhost para pruebas locales si no hay Atlas

client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)

# Verificación de conexión a la base de datos
try:
    client.admin.command('ping')
    print("✅ Conexión a MongoDB exitosa!")
except Exception as e:
    print(f"❌ Error conectando a MongoDB. Verifica que el servicio esté corriendo o tu MONGO_URI sea correcta.\nDetalle: {e}")

db = client["inventario_ciberseguridad"]
activos_collection = db["activos"]
vulnerabilidades_collection = db["vulnerabilidades"]

# =====================================================================
# CONCEPTOS ACADÉMICOS: VALIDACIÓN DE ESQUEMAS Y PATRONES DE DISEÑO
# =====================================================================
'''
[CONCEPTO DIDÁCTICO: PATRÓN DE DISEÑO RELACIONAL (Many-to-Many) en NoSQL]
En SQL tradicional, para relacionar Activos y Vulnerabilidades (muchos a muchos)
se crearía una tabla intermedia (ej. Activo_Vulnerabilidad). 
En MongoDB (NoSQL), dado que los documentos son flexibles y soportan arrays,
utilizamos un patrón híbrido: "Arreglo de Referencias". 
Dentro de cada documento de 'Activo', guardaremos un array llamado 'cves_asociados' 
que contendrá los ObjectIds (o códigos) de las vulnerabilidades.
Ventaja: Evita los 'JOINS' costosos en lectura (ej. $lookup) para la mayoría de 
operaciones básicas, reduciendo la latencia.

[CONCEPTO DIDÁCTICO: SCHEMA VALIDATION (Validación de Esquemas)]
Aunque MongoDB es "schema-less" (sin esquema), a nivel empresarial se impone
integridad referencial y de datos usando JSON Schema Validator.
A continuación, se muestra cómo se aplicaría esta regla a la colección de vulnerabilidades:

def setup_schema_validation():
    db.command({
        "collMod": "vulnerabilidades",
        "validator": {
            "$jsonSchema": {
                "bsonType": "object",
                "required": ["codigo_cve", "severidad"], # Campos obligatorios
                "properties": {
                    "codigo_cve": {
                        "bsonType": "string",
                        "pattern": "^CVE-\d{4}-\d{4,7}$", # Formato estricto (ej. CVE-2023-1234)
                        "description": "Debe ser un string con el formato CVE válido y es obligatorio"
                    },
                    "severidad": {
                        "enum": ["Bajo", "Medio", "Alto", "Crítico"],
                        "description": "Solo permite valores específicos de severidad"
                    }
                }
            }
        },
        "validationLevel": "strict"
    })
'''

# =====================================================================
# CONCEPTOS ACADÉMICOS: ÍNDICES Y EFICIENCIA EN BÚSQUEDAS
# =====================================================================
'''
[CONCEPTO DIDÁCTICO: CREACIÓN DE ÍNDICES]
Un índice en MongoDB utiliza una estructura de datos de Árbol B (B-Tree). 
En lugar de hacer un "Collection Scan" (leer cada documento uno por uno para 
encontrar un dato, O(N)), el índice permite buscar el valor recorriendo el 
árbol de manera logarítmica O(log N).

A continuación se simula la creación de índices críticos para el rendimiento:
'''
try:
    # 1. Índice Único en la colección de vulnerabilidades (campo codigo_cve).
    # Esto asegura que no insertemos dos veces la misma vulnerabilidad por error.
    vulnerabilidades_collection.create_index([("codigo_cve", pymongo.ASCENDING)], unique=True)
    
    # 2. Índice Ascendente en la colección de activos (campo ip).
    # Acelera drásticamente las búsquedas al filtrar dispositivos por su dirección IP.
    activos_collection.create_index([("ip", pymongo.ASCENDING)])
except Exception as e:
    print(f"Aviso sobre índices: {e}")

# =====================================================================
# RUTAS DE LA APLICACIÓN FLASK
# =====================================================================

@app.route("/")
def index():
    return redirect(url_for('listar_activos'))

@app.route("/activos", methods=["GET", "POST"])
def listar_activos():
    if request.method == "POST":
        # Inserción de un nuevo activo
        nuevo_activo = {
            "nombre": request.form.get("nombre"),
            "ip": request.form.get("ip"),
            "sistema_operativo": request.form.get("sistema_operativo"),
            "criticidad": request.form.get("criticidad"),
            "cves_asociados": [] # Inicialmente vacío, modelo de arreglo embebido.
        }
        activos_collection.insert_one(nuevo_activo)
        return redirect(url_for('listar_activos'))

    # [CONCEPTO DIDÁCTICO: BÚSQUEDAS AVANZADAS Y FILTROS ($regex)]
    # Capturamos el término de búsqueda de la URL (?busqueda=...)
    termino_busqueda = request.args.get("busqueda", "")
    filtro = {}
    
    if termino_busqueda:
        # Usamos $regex para permitir búsquedas parciales e insensibles a mayúsculas ($options: 'i')
        # Buscamos coincidencias tanto en el 'nombre' como en la 'ip' mediante el operador lógico $or
        filtro = {
            "$or": [
                {"nombre": {"$regex": termino_busqueda, "$options": "i"}},
                {"ip": {"$regex": termino_busqueda, "$options": "i"}}
            ]
        }

    # [CONCEPTO DIDÁCTICO: PROYECCIÓN (Projection)]
    # La proyección limita los campos que devuelve el servidor a la aplicación.
    # En lugar de traer todo el documento, solo traemos los campos que vamos a mostrar,
    # ahorrando ancho de banda de red y memoria RAM en el servidor de aplicación.
    proyeccion = {
        "_id": 1, 
        "nombre": 1, 
        "ip": 1, 
        "sistema_operativo": 1,
        "criticidad": 1,
        "cves_asociados": 1
    }

    # Ejecución de la consulta con el filtro y la proyección
    activos = list(activos_collection.find(filtro, proyeccion))
    todas_vulnerabilidades = list(vulnerabilidades_collection.find())

    return render_template("activos.html", activos=activos, cves=todas_vulnerabilidades, busqueda=termino_busqueda)

@app.route("/vulnerabilidades", methods=["GET", "POST"])
def listar_vulnerabilidades():
    if request.method == "POST":
        nueva_vuln = {
            "codigo_cve": request.form.get("codigo_cve"),
            "descripcion": request.form.get("descripcion"),
            "severidad": request.form.get("severidad"),
            "cvss": float(request.form.get("cvss", 0.0))
        }
        # En un escenario real, si el índice único salta porque el CVE ya existe,
        # deberíamos atrapar la excepción pymongo.errors.DuplicateKeyError
        try:
            vulnerabilidades_collection.insert_one(nueva_vuln)
        except pymongo.errors.DuplicateKeyError:
            pass # Ignoramos el error para efectos prácticos, el CVE no se inserta duplicado.
            
        return redirect(url_for('listar_vulnerabilidades'))

    # Listamos todas sin filtro para la vista de administración
    cves = list(vulnerabilidades_collection.find())
    return render_template("cves.html", cves=cves)

@app.route("/activos/<activo_id>/asignar", methods=["POST"])
def asignar_vulnerabilidad(activo_id):
    codigo_cve = request.form.get("codigo_cve")
    
    if codigo_cve:
        # [CONCEPTO DIDÁCTICO: OPERADOR DE ACTUALIZACIÓN $push]
        # NO sobrescribimos todo el documento del activo ni lo traemos a memoria.
        # En su lugar, indicamos a MongoDB que "empuje" ($push) el nuevo valor 
        # dentro del arreglo 'cves_asociados' de manera atómica.
        # Es mucho más rápido, concurrente y seguro contra condiciones de carrera.
        activos_collection.update_one(
            {"_id": ObjectId(activo_id)},
            {"$push": {"cves_asociados": codigo_cve}}
        )
    return redirect(url_for('listar_activos'))

@app.route("/activos/<activo_id>/remover", methods=["POST"])
def remover_vulnerabilidad(activo_id):
    codigo_cve = request.form.get("codigo_cve")
    
    if codigo_cve:
        # [CONCEPTO DIDÁCTICO: OPERADOR DE ACTUALIZACIÓN $pull]
        # Similar a $push, pero remueve del arreglo todas las instancias que 
        # coincidan con el valor proporcionado, de forma atómica a nivel de BD.
        activos_collection.update_one(
            {"_id": ObjectId(activo_id)},
            {"$pull": {"cves_asociados": codigo_cve}}
        )
    return redirect(url_for('listar_activos'))

if __name__ == "__main__":
    app.run(debug=True)
