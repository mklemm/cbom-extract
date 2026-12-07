plugins { id("buildsrc.convention.kotlin-library") }

description = "Apache Santuario XML Security knowledge base"
dependencies { api(project(":crypto-rules-api")) }
