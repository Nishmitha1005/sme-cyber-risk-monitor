# Stage 1: Build executable JAR with Maven & JDK 21
FROM maven:3.9.6-eclipse-temurin-21-alpine AS builder
WORKDIR /build
COPY pom.xml .
RUN mvn dependency:go-offline -B
COPY src ./src
RUN mvn clean package -DskipTests -B

# Stage 2: Minimal Alpine JRE 21 Runtime
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app

# Create non-root user and persistent data directory for H2
RUN addgroup -S sme && adduser -S sme -G sme && mkdir -p /app/data && chown -R sme:sme /app
USER sme

COPY --from=builder /build/target/sme-cyber-risk-monitor-1.0.0.jar /app/app.jar

EXPOSE 8085

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:8085/login || exit 1

ENTRYPOINT ["java", "-Xms256m", "-Xmx512m", "-jar", "/app/app.jar"]
