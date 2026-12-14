ARG JAVA_IMAGE
FROM ${JAVA_IMAGE}
WORKDIR /app
COPY target/classes /app/classes
COPY target/dependency /app/lib
USER 1000:1000
ENTRYPOINT ["java","-Xms64m","-Xmx384m","-cp","/app/classes:/app/lib/*","lab.channelguard.Main","serve"]
