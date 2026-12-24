resource "aws_ecs_cluster" "this" {
  name = var.name
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/ecs/${var.name}"
  retention_in_days = 30
}

resource "aws_iam_role" "execution" {
  name = "${var.name}-execution"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "task" {
  name = "${var.name}-task"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
    }]
  })
}

resource "aws_lb" "this" {
  name               = var.name
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = aws_subnet.public[*].id
}

resource "aws_lb_target_group" "gateway" {
  name        = "${var.name}-gw"
  port        = 8080
  protocol    = "HTTP"
  vpc_id      = aws_vpc.this.id
  target_type = "ip"
  health_check {
    path = "/health"
  }
}

resource "aws_lb_target_group" "dashboard" {
  name        = "${var.name}-dash"
  port        = 3000
  protocol    = "HTTP"
  vpc_id      = aws_vpc.this.id
  target_type = "ip"
  health_check {
    path = "/"
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.acm_certificate_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.dashboard.arn
  }
}

resource "aws_lb_listener_rule" "gateway" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 10
  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.gateway.arn
  }
  condition {
    path_pattern {
      values = ["/v1/*", "/mcp", "/mcp/*", "/health"]
    }
  }
}

resource "aws_ecs_task_definition" "gateway" {
  family                   = "${var.name}-gateway"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  container_definitions = jsonencode([{
    name      = "gateway"
    image     = var.gateway_image
    essential = true
    command   = ["node", "apps/gateway/dist/index.js"]
    portMappings = [{ containerPort = 8080, protocol = "tcp" }]
    environment = [
      { name = "CORDON_GATEWAY_PORT", value = "8080" },
      { name = "CORDON_CONTROL_PLANE_URL", value = "http://control-plane.cordon.local:8082" },
      { name = "CORDON_REDIS_URL", value = "rediss://${aws_elasticache_replication_group.redis.primary_endpoint_address}:6379" },
      { name = "CORDON_FAIL_MODE", value = "closed" },
      { name = "CORDON_ALLOW_UNSIGNED_POLICY", value = "false" },
      { name = "CORDON_POLICY_PATH", value = "/app/policies/default.yaml" }
    ]
    secrets = [
      { name = "CORDON_INTERNAL_TOKEN", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_INTERNAL_TOKEN::" },
      { name = "CORDON_OPERATOR_TOKEN", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_OPERATOR_TOKEN::" },
      { name = "CORDON_CLIENT_API_KEY", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_CLIENT_API_KEY::" },
      { name = "CORDON_VAULT_KEY", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_VAULT_KEY::" },
      { name = "CORDON_CANARY_SECRET", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_CANARY_SECRET::" },
      { name = "CORDON_SESSION_SECRET", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_SESSION_SECRET::" }
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.this.name
        awslogs-region        = var.aws_region
        awslogs-stream-prefix = "gateway"
      }
    }
    readonlyRootFilesystem = true
  }])
}

resource "aws_ecs_task_definition" "control" {
  family                   = "${var.name}-control"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  container_definitions = jsonencode([{
    name      = "control-plane"
    image     = var.control_plane_image
    essential = true
    command   = ["node", "apps/control-plane/dist/index.js"]
    portMappings = [{ containerPort = 8082, protocol = "tcp" }]
    environment = [
      { name = "CORDON_CONTROL_PORT", value = "8082" },
      { name = "CORDON_DATABASE_URL", value = "postgres://cordon@${aws_db_instance.postgres.address}:5432/cordon" }
    ]
    secrets = [
      { name = "CORDON_INTERNAL_TOKEN", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_INTERNAL_TOKEN::" },
      { name = "CORDON_OPERATOR_TOKEN", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_OPERATOR_TOKEN::" }
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.this.name
        awslogs-region        = var.aws_region
        awslogs-stream-prefix = "control"
      }
    }
    readonlyRootFilesystem = true
  }])
}

resource "aws_ecs_task_definition" "dashboard" {
  family                   = "${var.name}-dashboard"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  container_definitions = jsonencode([{
    name      = "dashboard"
    image     = var.dashboard_image
    essential = true
    portMappings = [{ containerPort = 3000, protocol = "tcp" }]
    environment = [
      { name = "CORDON_CONTROL_PLANE_URL", value = "http://control-plane.cordon.local:8082" },
      { name = "CORDON_GATEWAY_URL", value = "http://gateway.cordon.local:8080" }
    ]
    secrets = [
      { name = "CORDON_OPERATOR_TOKEN", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_OPERATOR_TOKEN::" },
      { name = "CORDON_CLIENT_API_KEY", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:CORDON_CLIENT_API_KEY::" }
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.this.name
        awslogs-region        = var.aws_region
        awslogs-stream-prefix = "dashboard"
      }
    }
  }])
}

resource "aws_service_discovery_private_dns_namespace" "this" {
  name = "cordon.local"
  vpc  = aws_vpc.this.id
}

resource "aws_service_discovery_service" "gateway" {
  name = "gateway"
  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.this.id
    dns_records {
      ttl  = 10
      type = "A"
    }
  }
}

resource "aws_service_discovery_service" "control" {
  name = "control-plane"
  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.this.id
    dns_records {
      ttl  = 10
      type = "A"
    }
  }
}

resource "aws_ecs_service" "gateway" {
  name            = "${var.name}-gateway"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.gateway.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"
  network_configuration {
    subnets         = aws_subnet.private[*].id
    security_groups = [aws_security_group.tasks.id]
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.gateway.arn
    container_name   = "gateway"
    container_port   = 8080
  }
  service_registries {
    registry_arn   = aws_service_discovery_service.gateway.arn
    container_name = "gateway"
    container_port = 8080
  }
}

resource "aws_ecs_service" "control" {
  name            = "${var.name}-control"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.control.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"
  network_configuration {
    subnets         = aws_subnet.private[*].id
    security_groups = [aws_security_group.tasks.id]
  }
  service_registries {
    registry_arn   = aws_service_discovery_service.control.arn
    container_name = "control-plane"
    container_port = 8082
  }
}

resource "aws_ecs_service" "dashboard" {
  name            = "${var.name}-dashboard"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.dashboard.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"
  network_configuration {
    subnets         = aws_subnet.private[*].id
    security_groups = [aws_security_group.tasks.id]
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.dashboard.arn
    container_name   = "dashboard"
    container_port   = 3000
  }
}
