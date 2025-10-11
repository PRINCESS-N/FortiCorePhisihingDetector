package FortiCoreAnimation

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"
)

func clearScreen() {
	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("cmd", "/c", "cls")
		cmd.Stdout = os.Stdout
		_ = cmd.Run()
	default:
		cmd := exec.Command("clear")
		cmd.Stdout = os.Stdout
		_ = cmd.Run()
	}
}

func animateText(text string, delay time.Duration) {
	for _, char := range text {
		fmt.Print(string(char))
		time.Sleep(delay)
	}
	fmt.Println()
}

func PrintAnimation() {
	clearScreen()

	// ANSI color codes
	red := "\033[31m"
	reset := "\033[0m"

	title := fmt.Sprintf("FortiCore Cyber Threat Intelligence Team - B345t5")
	animateText(title, 100*time.Millisecond)
	time.Sleep(500 * time.Millisecond)
	clearScreen()

	// Print again after animation
	fmt.Println(title)
	fmt.Println()

	// Banner art (keep it neutral-colored)
	banner := red +`
███████╗ ██████╗ ██████╗ ████████╗██╗ ██████╗ ██████╗ ██████╗ ███████╗
██╔════╝██╔═══██╗██╔══██╗╚══██╔══╝██║██╔════╝██╔═══██╗██╔══██╗██╔════╝
█████╗  ██║   ██║██████╔╝   ██║   ██║██║     ██║   ██║██████╔╝█████╗  
██╔══╝  ██║   ██║██╔══██╗   ██║   ██║██║     ██║   ██║██╔══██╗██╔══╝  
██║     ╚██████╔╝██║  ██║   ██║   ██║╚██████╗╚██████╔╝██║  ██║███████╗
╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝
`+reset

	fmt.Println(banner)
	fmt.Println("Let's go fishing...")
	fmt.Println()
}
