plugins { id("buildsrc.convention.kotlin-library") }

description = "Apache Santuario DOM/StAX and Java XML Digital Signature knowledge base"
dependencies { api(project(":crypto-rules-api")) }
