using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthService.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class RefreshTokenSessionStart : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTime>(
                name: "SessionStartedAtUtc",
                table: "refresh_tokens",
                type: "datetime2",
                nullable: false,
                defaultValue: new DateTime(1, 1, 1, 0, 0, 0, 0, DateTimeKind.Unspecified));

            // Hand-written: existing tokens would otherwise get 0001-01-01 and every live session would end at once.
            // Their best known session start is the token's own creation time.
            migrationBuilder.Sql("UPDATE refresh_tokens SET SessionStartedAtUtc = CreatedAtUtc;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "SessionStartedAtUtc",
                table: "refresh_tokens");
        }
    }
}
